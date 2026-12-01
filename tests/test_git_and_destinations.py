"""Keeping keys out of Git (C3) and backups out of vault directories (C4)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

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
