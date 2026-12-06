"""Keeping keys out of Git (C3) and backups out of vault directories (C4)."""

from __future__ import annotations

import errno
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.helpers import IS_WINDOWS, cli_env, copy_fixture, run_cli

git = shutil.which("git")
needs_git = pytest.mark.skipif(git is None, reason="git is not installed")


def _git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=True,
        env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=str(root)),
    )
    return result.stdout


def _staged(root: Path) -> list[str]:
    _git(root, "add", "-A")
    return _git(root, "diff", "--cached", "--name-only").split()


@needs_git
def test_init_makes_the_vault_invisible_to_git_add(tmp_path: Path) -> None:
    """C3: `git add -A` after init and record must not stage the key or database."""
    _git(tmp_path, "init", "-q")
    (tmp_path / "README.md").write_text("project")
    assert run_cli("init", str(tmp_path)).returncode == 0
    assert run_cli("record", "hello", "--path", str(tmp_path)).returncode == 0
    staged = _staged(tmp_path)
    assert staged == ["README.md"]
    assert not any(".agentvault" in path for path in staged)


@needs_git
def test_existing_1_0_0_vault_gets_the_same_protection(tmp_path: Path) -> None:
    """C3: a vault created by 1.0.0 becomes self-ignoring on its next use."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    _git(root, "init", "-q")
    assert run_cli("fetch", str(root)).returncode == 0
    assert not any(".agentvault" in path for path in _staged(root))


@needs_git
def test_tracked_vault_files_produce_a_warning(tmp_path: Path) -> None:
    """C3: if Git already tracks vault files, every inspection says so."""
    _git(tmp_path, "init", "-q")
    assert run_cli("init", str(tmp_path)).returncode == 0
    _git(tmp_path, "add", "-f", ".agentvault/context.key")
    status = run_cli("status", str(tmp_path))
    assert status.returncode == 0
    assert json.loads(status.stdout)["git_tracked_files"] == [".agentvault/context.key"]
    assert "Git already tracks" in status.stderr
    for command in (("verify", str(tmp_path)), ("record", "x", "--path", str(tmp_path))):
        result = run_cli(*command)
        assert result.returncode == 0
        assert "Git already tracks" in result.stderr
        assert "rotate-key protects only future data" in result.stderr


@needs_git
def test_the_tracked_files_warning_names_a_command_that_removes_them(tmp_path: Path) -> None:
    """Review 10 H2: the warning suggested `git rm -r --cached .agentvault` for a tracked
    `.agentvault.zip` backup (which holds the key), and flagged unrelated `.agentvaultrc`."""
    import shlex

    _git(tmp_path, "init", "-q")
    assert run_cli("init", str(tmp_path)).returncode == 0
    backup = run_cli("backup", str(tmp_path / ".agentvault.zip"), "--path", str(tmp_path))
    assert backup.returncode == 0, backup.stderr
    (tmp_path / ".agentvaultrc").write_text("not a vault file\n")
    _git(tmp_path, "add", "-f", ".agentvault.zip", ".agentvaultrc", ".agentvault/context.key")
    status = run_cli("status", str(tmp_path))
    assert json.loads(status.stdout)["git_tracked_files"] == [
        ".agentvault.zip",
        ".agentvault/context.key",
    ]
    command = status.stderr.split("Remove them from the index with '", 1)[1].split("'", 1)[0]
    words = shlex.split(command, posix=not IS_WINDOWS)
    assert words[:2] == ["git", "rm"]
    _git(tmp_path, *words[1:])
    remaining = subprocess.run(
        ["git", "-C", str(tmp_path), "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert remaining == [".agentvaultrc"]


@needs_git
def test_backup_inside_a_work_tree_warns(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    assert run_cli("init", str(tmp_path)).returncode == 0
    result = run_cli("backup", str(tmp_path / "backup.zip"), "--path", str(tmp_path))
    assert result.returncode == 0
    assert "not ignored" in result.stderr
    (tmp_path / ".gitignore").write_text("*.zip\n")
    quiet = run_cli("backup", str(tmp_path / "other.zip"), "--path", str(tmp_path))
    assert quiet.returncode == 0 and "not ignored" not in quiet.stderr


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    assert run_cli("record", "keep me", "--path", str(root)).returncode == 0
    return root


def _assert_intact(root: Path) -> None:
    result = run_cli("fetch", str(root))
    assert result.returncode == 0, result.stderr
    assert [m["content"] for m in json.loads(result.stdout)["memories"]] == ["keep me"]


@pytest.mark.parametrize(
    "destination",
    [
        ".agentvault/context.key",
        ".agentvault/context.db",
        ".agentvault/backups/mine.zip",
        ".agentvault/new.zip",
        "sub/../.agentvault/context.key",
        ".AgentVault/context.key",
    ],
)
def test_backup_refuses_destinations_inside_the_vault(vault: Path, destination: str) -> None:
    """C4: 1.0.0 overwrote context.key with the archive and the vault became undecryptable."""
    (vault / "sub").mkdir(exist_ok=True)
    key_before = (vault / ".agentvault" / "context.key").read_bytes()
    result = run_cli("backup", str(vault / destination), "--path", str(vault), "--force")
    assert result.returncode == 1
    assert "inside an Agent-Vault directory" in result.stderr
    assert (vault / ".agentvault" / "context.key").read_bytes() == key_before
    _assert_intact(vault)


def test_backup_refuses_a_relative_destination_inside_the_vault(vault: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "agent_vault", "backup", ".agentvault/context.key", "--force"],
        cwd=vault,
        env=cli_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "inside an Agent-Vault directory" in result.stderr
    _assert_intact(vault)


def test_backup_refuses_another_projects_vault(vault: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    assert run_cli("init", str(other)).returncode == 0
    result = run_cli("backup", str(other / ".agentvault" / "x.zip"), "--path", str(vault))
    assert result.returncode == 1 and "inside an Agent-Vault directory" in result.stderr


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX symlinks")
def test_backup_refuses_a_symlinked_route_into_the_vault(vault: Path, tmp_path: Path) -> None:
    alias = tmp_path / "alias"
    alias.symlink_to(vault / ".agentvault", target_is_directory=True)
    result = run_cli("backup", str(alias / "context.key"), "--path", str(vault), "--force")
    assert result.returncode == 1
    _assert_intact(vault)


def test_backup_refuses_a_hard_link_to_the_key(vault: Path, tmp_path: Path) -> None:
    linked = tmp_path / "looks-harmless.zip"
    os.link(vault / ".agentvault" / "context.key", linked)
    result = run_cli("backup", str(linked), "--path", str(vault), "--force")
    assert result.returncode == 1
    assert "hard links" in result.stderr
    _assert_intact(vault)


def test_backup_to_a_safe_location_still_works(vault: Path, tmp_path: Path) -> None:
    destination = tmp_path / "backups" / "nested" / "vault.zip"
    result = run_cli("backup", str(destination), "--path", str(vault))
    assert result.returncode == 0, result.stderr
    assert destination.is_file()


def test_a_git_program_planted_in_the_project_is_never_run(tmp_path: Path) -> None:
    """Git is looked up only in absolute PATH entries, never in the current directory.

    On Windows a program lookup tries the current directory first, and on any
    system an empty or relative PATH entry means the current directory. Agents
    run Agent-Vault from the project root, which may be an untrusted clone.
    """
    root = tmp_path / "project"
    root.mkdir()
    marker = tmp_path / "planted-git-ran"
    if IS_WINDOWS:
        (root / "git.bat").write_text(f'@echo off\r\necho ran> "{marker}"\r\n')
        (root / "git.cmd").write_text(f'@echo off\r\necho ran> "{marker}"\r\n')
        path = os.environ.get("PATH", "")
    else:
        planted = root / "git"
        planted.write_text(f"#!/bin/sh\necho ran > '{marker}'\n")
        planted.chmod(0o755)
        path = os.pathsep.join([".", "", os.environ.get("PATH", "")])
    env = cli_env({"PATH": path})
    archive = tmp_path / "backup.zip"
    for args in (
        ["init", "."],
        ["record", "a memory"],
        ["status", "."],
        ["verify", "."],
        ["backup", str(archive)],
    ):
        result = subprocess.run(
            [sys.executable, "-m", "agent_vault", *args],
            cwd=root,
            env=env,
            capture_output=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, (args, result.stderr)
    assert not marker.exists()


@pytest.mark.skipif(git is None, reason="git is not installed")
def test_1_0_0_restore_leftovers_next_to_a_vault_are_ignored_then_moved(tmp_path: Path) -> None:
    """A 1.0.0 restore killed after installing the new vault leaves the old one beside it.

    That copy holds a key. It must never be picked up by `git add`, and
    `verify --repair` moves it inside the vault instead of leaving it there.
    """
    root = tmp_path / "project"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    assert run_cli("init", str(root)).returncode == 0
    previous = root / ".agentvault.previous-1a2b3c"
    previous.mkdir(mode=0o700)
    for name in ("context.db", "context.key"):
        shutil.copyfile(root / ".agentvault" / name, previous / name)

    assert run_cli("status", str(root)).returncode == 0
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    staged = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--name-only"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert ".agentvault" not in staged

    repaired = run_cli("verify", "--repair", str(root))
    assert repaired.returncode == 0, repaired.stderr
    assert any("1.0.0 restore" in action for action in json.loads(repaired.stdout)["repaired"])
    assert not previous.exists()
    moved = list(
        (root / ".agentvault" / "backups").glob("1.0.0-restore-*/.agentvault.previous-1a2b3c")
    )
    assert len(moved) == 1 and (moved[0] / "context.key").is_file()
    assert json.loads(run_cli("status", str(root)).stdout)["interrupted_restore"] == []


@pytest.mark.skipif(git is None, reason="git is not installed")
def test_a_killed_backup_leaves_nothing_git_would_pick_up(tmp_path: Path) -> None:
    """The unfinished archive holds the key; it must never show up as an untracked file."""
    from tests.helpers import REPO

    root = tmp_path / "project"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    assert run_cli("init", str(root)).returncode == 0
    assert run_cli("record", "secret plan", "--path", str(root)).returncode == 0
    destination = root / "backups" / "vault.zip"
    killed = subprocess.run(
        [
            sys.executable,
            str(REPO / "tests" / "crash_driver.py"),
            "crash",
            "backup.archive-written",
            "1",
            "--",
            "backup",
            str(destination),
            "--path",
            str(root),
        ],
        env=cli_env(),
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert killed.returncode == 86, killed.stderr
    assert not destination.exists()
    untracked = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert ".tmp" not in untracked, untracked


def test_removing_a_private_directory_keeps_it_ignored_until_it_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interrupted at any deletion, what is left is still in a Git-ignored directory."""
    from agent_vault import fs

    names = ["b.zip", "context.db", "context.key", "vault.zip", "manifest.json"]

    def build() -> Path:
        directory = tmp_path / "workspace"
        directory.mkdir()
        fs.ensure_self_ignoring(directory)
        (directory / "nested").mkdir()
        fs.ensure_self_ignoring(directory / "nested")
        for name in names:
            (directory / name).write_bytes(b"secret")
            (directory / "nested" / name).write_bytes(b"secret")
        return directory

    real_unlink = os.unlink
    total = 2 * (len(names) + 1)
    for stop in range(total + 1):
        directory = build()
        calls = {"n": 0}

        def interrupted(
            path: object,
            *args: object,
            _calls: dict[str, int] = calls,
            _stop: int = stop,
            **kwargs: object,
        ) -> None:
            _calls["n"] += 1
            if _calls["n"] > _stop:
                raise KeyboardInterrupt
            real_unlink(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "unlink", interrupted)
        try:
            fs.remove_tree(directory)
        except KeyboardInterrupt:
            pass
        finally:
            monkeypatch.setattr(os, "unlink", real_unlink)
        for folder in (directory, directory / "nested"):
            if folder.is_dir():
                left = {entry.name for entry in folder.iterdir()} - {"nested"}
                assert not left or ".gitignore" in left, (stop, folder, left)
        if directory.exists():
            fs.remove_tree(directory)


def test_a_second_backup_leaves_a_slow_first_backup_alone(tmp_path: Path) -> None:
    """A directory's time does not change while the archive inside it is written."""
    import time

    from agent_vault import fs
    from agent_vault.vault import discard_locked_dir, make_locked_dir

    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    destination = tmp_path / "out" / "vault.zip"
    destination.parent.mkdir()
    running = make_locked_dir(fs.temporary_sibling(destination))  # still being written
    abandoned = fs.temporary_sibling(destination)
    abandoned.mkdir(mode=0o700)
    long_ago = time.time() - 3600
    try:
        for path in (running, running / ".operation.lock", abandoned):
            os.utime(path, (long_ago, long_ago))

        result = run_cli("backup", str(destination), "--path", str(root))

        assert result.returncode == 0, result.stderr
        assert running.exists(), "the running backup's directory was removed"
        assert not abandoned.exists()
    finally:
        discard_locked_dir(running)


def test_another_vault_under_another_name_is_not_a_backup_destination(tmp_path: Path) -> None:
    """A bind mount or share can show another project's vault under any name.

    A backup must never replace that vault's key or database. Writing a new
    archive next to such files (beside an extracted backup, say) is allowed:
    it replaces nothing.
    """
    root = tmp_path / "project"
    other = tmp_path / "other"
    for directory in (root, other):
        directory.mkdir()
        assert run_cli("init", str(directory)).returncode == 0
    mounted = tmp_path / "mnt"
    mounted.mkdir()
    for name in ("context.db", "context.key"):
        (mounted / name).write_bytes((other / ".agentvault" / name).read_bytes())
    key_before = (mounted / "context.key").read_bytes()

    for name in ("context.key", "context.db"):
        result = run_cli("backup", str(mounted / name), "--path", str(root), "--force")
        assert result.returncode == 1, (name, result.stdout)
        assert "inside an Agent-Vault directory" in result.stderr
    assert (mounted / "context.key").read_bytes() == key_before

    extracted = tmp_path / "home" / "backups"  # an archive unpacked in place
    extracted.mkdir(parents=True)
    for name in ("context.db", "context.key"):
        (extracted / name).write_bytes(b"from an extracted archive")
    for target in (extracted / "second.zip", extracted / "nested" / "third.zip"):
        allowed = run_cli("backup", str(target), "--path", str(root))
        assert allowed.returncode == 0, (target, allowed.stderr)


@pytest.mark.skipif(git is None, reason="git is not installed")
@pytest.mark.parametrize("command", ["fetch", "status", "init", "restore"])
def test_an_interrupted_1_0_0_restore_is_ignored_before_it_is_repaired(
    tmp_path: Path, command: str
) -> None:
    """With no .agentvault, commands stop at the leftovers; they must still be ignored."""
    from tests.helpers import fixture_archive

    root = copy_fixture("restore-crash", tmp_path / "project")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for leftover in root.iterdir():
        gitignore = leftover / ".gitignore"
        if leftover.name.startswith(".agentvault.") and gitignore.exists():
            gitignore.unlink()
    args = {
        "fetch": ["fetch", str(root)],
        "status": ["status", str(root)],
        "init": ["init", str(root)],
        "restore": [
            "restore",
            str(fixture_archive("backup-v1", tmp_path / "archive.zip")),
            "--path",
            str(root),
        ],
    }[command]
    run_cli(*args)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    staged = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--name-only"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert ".agentvault" not in staged, staged


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX symlink race")
def test_a_directory_swapped_for_a_link_during_removal_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cleanup can run in a folder other users can write to (a backup in /tmp).

    Another user plants a directory, lets it be listed, then replaces it with
    a link to the victim's files. The deletion must not continue through it.
    """
    from agent_vault import fs

    victim = tmp_path / "victim"
    (victim / "keep").mkdir(parents=True)
    (victim / "secret.txt").write_text("keep me")
    (victim / "keep" / "id_rsa").write_text("keep me too")
    planted = tmp_path / "shared" / ".backup.zip.0123456789abcdef.tmp"
    (planted / "sub").mkdir(parents=True)
    (planted / "sub" / "secret.txt").write_text("bait")

    real_unlink = os.unlink
    swapped: list[bool] = []

    def swap_after_listing(path: object, *args: object, **kwargs: object) -> None:
        if not swapped and os.path.basename(os.fspath(path)) == "secret.txt":  # type: ignore[arg-type]
            swapped.append(True)  # the attacker swaps once
            shutil.rmtree(planted / "sub")
            (planted / "sub").symlink_to(victim, target_is_directory=True)
        real_unlink(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "unlink", swap_after_listing)
    try:
        fs.remove_tree(planted)
    except OSError:
        pass
    monkeypatch.setattr(os, "unlink", real_unlink)
    assert swapped, "the swap did not happen"
    assert (victim / "secret.txt").read_text() == "keep me"
    assert (victim / "keep" / "id_rsa").read_text() == "keep me too"


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX path lengths")
def test_a_very_deep_tree_is_refused_without_a_crash(tmp_path: Path) -> None:
    """A planted tree deeper than Python's recursion limit must not crash a backup."""
    from agent_vault import fs

    deep = tmp_path / "deep"
    deep.mkdir()
    fd = os.open(deep, os.O_RDONLY)
    try:
        for _ in range(1100):  # deeper than the default recursion limit
            os.mkdir("d", dir_fd=fd)
            child = os.open("d", os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)
    with pytest.raises(OSError):
        fs.remove_tree(deep)


def test_cleanup_never_creates_a_lock_file(tmp_path: Path) -> None:
    """A lock file created by cleanup in a directory being deleted would stop its removal."""
    from agent_vault.errors import AgentVaultError
    from agent_vault.locking import VaultLock

    directory = tmp_path / "workspace"
    directory.mkdir()
    with pytest.raises(AgentVaultError):
        VaultLock(directory, exclusive=True, timeout=0, create=False).acquire()
    assert not (directory / ".operation.lock").exists()


def test_a_published_backup_is_not_reported_as_failed_by_its_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    from agent_vault import fs
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    real_remove = fs.remove_tree

    def busy(path: Path) -> None:
        if ".tmp" in path.name or ".snapshot-" in path.name:
            raise OSError(errno.ENOTEMPTY, "another process created a file here")
        real_remove(path)

    monkeypatch.setattr(fs, "remove_tree", busy)
    destination = tmp_path / "out" / "vault.zip"
    destination.parent.mkdir()
    assert backup(root, destination)["status"] == "backed-up"
    assert destination.is_file()


def test_backups_work_where_the_destination_cannot_lock_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some network file systems refuse locks; a backup there must still work."""
    from agent_vault import locking
    from agent_vault.errors import RepositoryError
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    destination = tmp_path / "share" / "vault.zip"
    destination.parent.mkdir()
    real_acquire = locking.VaultLock.acquire

    def no_locks_on_the_share(self: locking.VaultLock) -> None:
        if destination.parent in self.storage.parents or self.storage.parent == destination.parent:
            raise RepositoryError("Unable to acquire the Agent-Vault operation lock: not supported")
        real_acquire(self)

    monkeypatch.setattr(locking.VaultLock, "acquire", no_locks_on_the_share)
    assert backup(root, destination)["status"] == "backed-up"
    assert destination.is_file()


def test_backup_cleanup_never_deletes_folders_it_did_not_create(tmp_path: Path) -> None:
    """Only names a backup really creates are removed, not look-alikes of the user's."""
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    out = tmp_path / "out"
    mine = out / ".vault.zip.snapshot-daily" / "photos"
    mine.mkdir(parents=True)
    (mine / "img1.txt").write_text("not Agent-Vault's")
    old = 1_000_000_000
    for path in (mine / "img1.txt", mine, mine.parent):
        os.utime(path, (old, old))
    assert run_cli("backup", str(out / "vault.zip"), "--path", str(root)).returncode == 0
    assert (mine / "img1.txt").read_text() == "not Agent-Vault's"


def test_vault_file_names_are_refused_in_any_letter_case(tmp_path: Path) -> None:
    """On a case-insensitive file system "Context.Key" is the vault's key."""
    root = tmp_path / "project"
    other = tmp_path / "other"
    for directory in (root, other):
        directory.mkdir()
        assert run_cli("init", str(directory)).returncode == 0
    mounted = tmp_path / "mnt"  # the other vault's files under another name
    mounted.mkdir()
    for name in ("context.db", "context.key"):
        (mounted / name).write_bytes((other / ".agentvault" / name).read_bytes())
    for name in ("Context.Key", "CONTEXT.DB", "context.db-WAL", "Context.Key.Pending"):
        result = run_cli("backup", str(mounted / name), "--path", str(root), "--force")
        assert result.returncode == 1, (name, result.stdout)
        assert "inside an Agent-Vault directory" in result.stderr


def test_nothing_is_written_inside_a_vault_directory_seen_under_another_name(
    tmp_path: Path,
) -> None:
    """A bind mount or share can show another project's vault directory under any name.

    Its lock file tells it apart from an extracted backup, beside which new
    archives may still be written.
    """
    root = tmp_path / "project"
    other = tmp_path / "other"
    for directory in (root, other):
        directory.mkdir()
        assert run_cli("init", str(directory)).returncode == 0
        assert run_cli("record", "x", "--path", str(directory)).returncode == 0
    seen = tmp_path / "share"
    shutil.copytree(other / ".agentvault", seen)
    (seen / "backups").mkdir(exist_ok=True)
    for target in (seen / "new.zip", seen / "backups" / "pre-restore-x.zip"):
        result = run_cli("backup", str(target), "--path", str(root), "--force")
        assert result.returncode == 1, (target, result.stdout)
        assert "inside an Agent-Vault directory" in result.stderr
        assert not target.exists()

    extracted = tmp_path / "unpacked"
    extracted.mkdir()
    for name in ("context.db", "context.key", "manifest.json"):
        (extracted / name).write_bytes(b"from an extracted archive")
    allowed = run_cli("backup", str(extracted / "again.zip"), "--path", str(root))
    assert allowed.returncode == 0, allowed.stderr


def test_a_backup_never_replaces_an_archive_that_appeared_meanwhile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without --force, a backup to the same path that finished first keeps its archive.

    The other archive appears at the last moment: as this backup moves its
    finished archive into place.
    """
    from agent_vault import fs
    from agent_vault.errors import LifecycleError
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    destination = tmp_path / "vault.zip"
    real_step = fs.durable_step
    armed = {"now": False}

    def step(name: str) -> None:
        if name == "backup.archive-written":
            armed["now"] = True
        real_step(name)

    def racing(real: Any) -> Any:
        def move(source: object, target: object, *args: Any, **kwargs: Any) -> Any:
            if armed["now"] and Path(str(target)) == destination:
                armed["now"] = False
                destination.write_bytes(b"the other backup")
            return real(source, target, *args, **kwargs)

        return move

    monkeypatch.setattr(fs, "durable_step", step)
    for name in ("replace", "rename", "link"):
        monkeypatch.setattr(os, name, racing(getattr(os, name)))
    with pytest.raises(LifecycleError, match="already exists"):
        backup(root, destination)
    assert destination.read_bytes() == b"the other backup"


@pytest.mark.skipif(IS_WINDOWS, reason="Windows publishes an archive with one rename")
@pytest.mark.parametrize("code", [errno.ENOSYS, errno.EACCES, errno.EIO])
def test_backups_work_where_hard_links_fail_for_any_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """A FUSE file system without link() answers ENOSYS; no link error may stop a backup.

    Automatic backups are published the same way, so a 1.0.0 vault on such a
    file system must still migrate.
    """
    from agent_vault.errors import LifecycleError
    from agent_vault.lifecycle import backup, migrate
    from agent_vault.storage import initialize

    def no_link(*args: object, **kwargs: object) -> None:
        raise OSError(code, os.strerror(code))

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    destination = tmp_path / "out" / "vault.zip"
    monkeypatch.setattr(os, "link", no_link)

    assert backup(root, destination)["status"] == "backed-up"
    with pytest.raises(LifecycleError, match="already exists"):
        backup(root, destination)
    assert migrate(legacy)["status"] == "migrated"
    monkeypatch.undo()
    assert not list(destination.parent.glob(".vault.zip.*"))
    restored = run_cli("restore", str(destination), "--path", str(tmp_path / "restored"))
    assert restored.returncode == 0, restored.stderr


def _deny_inside(monkeypatch: pytest.MonkeyPatch, folder: Path) -> None:
    """Make every entry inside ``folder`` unreadable, as when another account owns it."""

    def guarded(function: Any) -> Any:
        def call(path: Any, *args: Any, **kwargs: Any) -> Any:
            inside = isinstance(path, (str, bytes, os.PathLike)) and (
                Path(os.fsdecode(path)).parent == folder
            )
            if inside:
                raise PermissionError(errno.EACCES, "Permission denied", os.fsdecode(path))
            return function(path, *args, **kwargs)

        return call

    monkeypatch.setattr(os, "lstat", guarded(os.lstat))
    monkeypatch.setattr(os, "stat", guarded(os.stat))


@pytest.mark.parametrize("killed_backup", [False, True], ids=["one-link", "killed-backup-link"])
def test_a_folder_that_cannot_be_searched_does_not_block_a_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, killed_backup: bool
) -> None:
    """Review 8 F1: a workspace-like folder that another account owns (in /tmp, a public folder)."""
    from agent_vault.errors import LifecycleError
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    destination = tmp_path / "out" / "x.zip"
    assert backup(root, destination)["status"] == "backed-up"
    if killed_backup:
        workspace = destination.parent / ".x.zip.fedcba9876543210.tmp"
        workspace.mkdir()
        os.link(destination, workspace / "x.zip")
    blocked = destination.parent / ".x.zip.0123456789abcdef.tmp"
    blocked.mkdir()
    _deny_inside(monkeypatch, blocked)

    assert backup(root, destination, overwrite=True)["status"] == "backed-up"
    with pytest.raises(LifecycleError, match="already exists"):
        backup(root, destination)


@pytest.mark.skipif(
    IS_WINDOWS or os.geteuid() == 0, reason="needs POSIX permissions that apply to this user"
)
def test_a_folder_that_cannot_be_searched_does_not_block_a_backup_for_real(tmp_path: Path) -> None:
    """Review 8 F1, with real permissions (CI runs as an ordinary user)."""
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    destination = tmp_path / "out" / "x.zip"
    assert run_cli("backup", str(destination), "--path", str(root)).returncode == 0
    blocked = destination.parent / ".x.zip.0123456789abcdef.tmp"
    blocked.mkdir(mode=0o000)
    try:
        forced = run_cli("backup", str(destination), "--force", "--path", str(root))
        assert forced.returncode == 0, forced.stderr
        again = run_cli("backup", str(destination), "--path", str(root))
        assert again.returncode == 1 and "already exists" in again.stderr, again.stderr
    finally:
        blocked.chmod(0o700)


def test_a_temporary_link_removed_during_the_check_does_not_block_a_forced_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review 8 F4: another backup removes its temporary link while this one counts links."""
    from agent_vault import lifecycle
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    destination = tmp_path / "out" / "x.zip"
    assert lifecycle.backup(root, destination)["status"] == "backed-up"
    temporary = destination.parent / ".x.zip.fedcba9876543210.tmp" / "x.zip"
    temporary.parent.mkdir()
    os.link(destination, temporary)
    count = lifecycle._links_in_own_workspaces

    def racing(path: Path) -> int:
        if temporary.exists():
            temporary.unlink()  # the other backup finishes publishing just now
        return count(path)

    monkeypatch.setattr(lifecycle, "_links_in_own_workspaces", racing)
    assert lifecycle.backup(root, destination, overwrite=True)["status"] == "backed-up"


def test_a_refused_backup_creates_no_folders(tmp_path: Path) -> None:
    """Review 8 F3: 1.0.0 checked the vault before creating the destination's folders."""
    elsewhere = tmp_path / "not-a-vault"
    elsewhere.mkdir()
    target = tmp_path / "se" / "out" / "deep" / "x.zip"
    result = run_cli("backup", str(target), "--path", str(elsewhere))
    assert result.returncode == 1, result.stderr
    assert not (tmp_path / "se").exists()


def test_what_a_killed_1_0_0_backup_left_is_removed_or_reported(tmp_path: Path) -> None:
    """Review 8 F2: 1.0.0 left `.x.zip.<32 hex>.tmp` and `agent-vault-backup-*` beside the archive.

    Both can hold the key. The temporary archive is named after the archive,
    so a backup to it removes it once it is ten minutes old; the folder is not,
    so the backup only reports it.
    """
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    destination = tmp_path / "out" / "x.zip"
    destination.parent.mkdir()
    stale_archive = destination.parent / f".x.zip.{'a' * 32}.tmp"
    fresh_archive = destination.parent / f".x.zip.{'b' * 32}.tmp"
    folder = destination.parent / "agent-vault-backup-k3x_9q2z"
    folder.mkdir()
    for path in (stale_archive, fresh_archive, folder / "context.db", folder / "context.key"):
        path.write_bytes(b"left by 1.0.0")
    hour_ago = time.time() - 3600
    for path in (stale_archive, folder / "context.db", folder / "context.key", folder):
        os.utime(path, (hour_ago, hour_ago))

    result = run_cli("backup", str(destination), "--path", str(root))
    assert result.returncode == 0, result.stderr
    assert not stale_archive.exists()
    assert fresh_archive.exists()  # a 1.0.0 backup may still be writing it
    assert (folder / "context.key").exists()  # not named after this archive: not ours to delete
    warnings = json.loads(result.stdout)["warnings"]
    assert any(folder.name in warning and "key" in warning for warning in warnings), warnings
    assert folder.name in result.stderr


@pytest.mark.parametrize(
    "name", [".agentvault.zip", ".agentvault.bak/vault.zip", ".AgentVault.old/x.zip"]
)
def test_a_backup_may_be_named_like_the_vault_folder(tmp_path: Path, name: str) -> None:
    """Review 9 G4: only `.agentvault` and its leftover folders are vault places.

    1.0.0 accepted `.agentvault.zip`; 1.1 refused every name that started
    with `.agentvault.`, including the archive's own name.
    """
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    destination = tmp_path / "out" / name
    assert backup(root, destination)["status"] == "backed-up"
    assert run_cli("restore", str(destination), "--path", str(tmp_path / "back")).returncode == 0


@pytest.mark.parametrize(
    "folder",
    [
        ".agentvault",
        ".AGENTVAULT",
        ".agentvault.tmp-1a2b",
        ".AgentVault.Previous-1a2b",
        ".agentvault.restore-x",
    ],
)
def test_a_backup_is_still_refused_inside_the_vault_and_its_leftovers(
    tmp_path: Path, folder: str
) -> None:
    """The folders that hold a vault's key: its own and the ones a killed command leaves."""
    from agent_vault.errors import LifecycleError
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    with pytest.raises(LifecycleError, match="inside an Agent-Vault directory"):
        backup(root, tmp_path / "out" / folder / "x.zip")
    assert not (tmp_path / "out").exists()


def test_leftovers_in_another_letter_case_are_found_where_names_ignore_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review 9 G3: on Windows and macOS `Vault.zip` and `vault.zip` name the same file.

    A backup killed while writing `Vault.zip` leaves `.Vault.zip.<hex>.tmp`,
    which holds the key; a later backup typed as `vault.zip` must remove it.
    One killed after linking leaves a second name for the archive in such a
    folder; a forced backup must not take it for a vault file's link. (Run
    here with the case-insensitive matching those systems get; inside the
    folder, the link has the spelling a case-insensitive lookup finds.)
    """
    from agent_vault import lifecycle
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    monkeypatch.setattr(lifecycle, "NAMES_IGNORE_CASE", True, raising=False)
    root = tmp_path / "project"
    root.mkdir()
    initialize(root)
    out = tmp_path / "out"
    out.mkdir()
    destination = out / "vault.zip"

    killed_writing = out / ".Vault.zip.0123456789abcdef.tmp"
    killed_writing.mkdir()
    (killed_writing / "Vault.zip").write_bytes(b"a partial archive with the key")
    hour_ago = time.time() - 3600
    for path in (killed_writing / "Vault.zip", killed_writing):
        os.utime(path, (hour_ago, hour_ago))
    assert backup(root, destination)["status"] == "backed-up"
    assert not killed_writing.exists()

    killed_linking = out / ".VAULT.ZIP.fedcba9876543210.tmp"
    killed_linking.mkdir()
    os.link(destination, killed_linking / "vault.zip")
    assert backup(root, destination, overwrite=True)["status"] == "backed-up"
