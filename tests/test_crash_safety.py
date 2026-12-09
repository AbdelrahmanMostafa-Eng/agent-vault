"""Kill a real subprocess at every crash point of every mutating command.

For each command the test first traces every crash point the command passes
(`fs.durable_step`, which includes the moment before every SQLite COMMIT),
then, for each point, starts from a fresh copy of the same vault, kills the
command there with `os._exit`, and checks that:

* the vault is either fully in its old state or fully in its new state;
* every memory that was acknowledged before the command is intact;
* `verify` passes after the next ordinary command (recovery is automatic).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from diarist.storage import repository_dir
from tests.helpers import (
    IS_WINDOWS,
    REPO,
    cli_env,
    copy_fixture,
    copy_vault_tree,
    fixture_info,
    memories_of,
    run_cli,
)

DRIVER = REPO / "tests" / "crash_driver.py"
CRASHED = 86
INTERRUPTED = 130


def drive(
    mode: str, *args: str, step: tuple[str, int] | None = None
) -> subprocess.CompletedProcess[str]:
    options = [] if step is None else [step[0], str(step[1])]
    return subprocess.run(
        [sys.executable, str(DRIVER), mode, *options, "--", *args],
        env=cli_env(),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def crash_points(args: list[str]) -> list[tuple[str, int]]:
    result = drive("trace", *args)
    assert result.returncode == 0, result.stderr
    points = []
    for line in result.stderr.splitlines():
        if line.startswith("STEP "):
            _, name, occurrence = line.split()
            points.append((name, int(occurrence)))
    assert points, "the command passed no crash points"
    return points


def ids(root: Path) -> set[str]:
    return {memory["id"] for memory in memories_of(run_cli("fetch", str(root)))}


def assert_verifies(root: Path) -> None:
    result = run_cli("verify", str(root))
    assert result.returncode == 0, result.stderr


@dataclass
class Scenario:
    name: str
    setup: Callable[[Path], Path]
    args: Callable[[Path, Path], list[str]]
    check: Callable[[Path, Path, set[str]], None]
    # Memories known before the command, when reading them would itself
    # change the vault (reading a 1.0.0 rotation leftover recovers it).
    known_before: set[str] | None = None


def _new_vault(base: Path) -> Path:
    root = base / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    for text in ("alpha", "beta"):
        assert run_cli("record", text, "--tag", "t", "--path", str(root)).returncode == 0
    return root


def _legacy_vault(base: Path) -> Path:
    return copy_fixture("schema-1.1", base / "project")


def _old_or_new(
    expected_new: Callable[[set[str]], set[str]],
) -> Callable[[Path, Path, set[str]], None]:
    def check(root: Path, base: Path, before: set[str]) -> None:
        after = ids(root)
        assert after in (before, expected_new(before)), (before, after)
        assert_verifies(root)

    return check


def _same_memories(root: Path, base: Path, before: set[str]) -> None:
    assert ids(root) == before
    assert_verifies(root)


def _backup_check(root: Path, base: Path, before: set[str]) -> None:
    assert ids(root) == before
    assert_verifies(root)
    archive = base / "out" / "vault.zip"
    if archive.exists():
        target = base / "check-restore"
        result = run_cli("restore", str(archive), "--path", str(target))
        assert result.returncode == 0, result.stderr
        assert ids(target) == before
        # Whatever the killed backup left next to the archive, the next backup
        # to the same path can replace it.
        again = run_cli("backup", str(archive), "--path", str(root), "--force")
        assert again.returncode == 0, again.stderr


def _restore_new_check(root: Path, base: Path, before: set[str]) -> None:
    target = base / "target"
    if (repository_dir(target)).exists():
        assert ids(target) == before
        assert_verifies(target)
    status = json.loads(run_cli("status", str(target)).stdout) if target.exists() else None
    if status is not None and not status["initialized"]:
        assert not (repository_dir(target)).exists()


def _restore_over_check(root: Path, base: Path, before: set[str]) -> None:
    archive_ids = {m["id"] for m in json.loads((base / "archive-ids.json").read_text())}
    after = ids(root)
    assert after in (before, archive_ids), (before, after, archive_ids)
    assert_verifies(root)


def _init_check(root: Path, base: Path, before: set[str]) -> None:
    target = base / "fresh"
    if (repository_dir(target)).exists():
        assert ids(target) == set()
        assert_verifies(target)
    else:
        assert run_cli("init", str(target)).returncode == 0


def _setup_restore_over(base: Path) -> Path:
    root = _new_vault(base)
    source = base / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    assert run_cli("record", "from the archive", "--path", str(source)).returncode == 0
    archive = base / "archive.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    (base / "archive-ids.json").write_text(json.dumps(memories_of(run_cli("fetch", str(source)))))
    return root


def _repair_check(root: Path, base: Path, before: set[str]) -> None:
    repaired = run_cli("verify", "--repair", str(root))
    assert repaired.returncode == 0, repaired.stderr
    assert ids(root) == before
    assert_verifies(root)


def _setup_init(base: Path) -> Path:
    (base / "fresh").mkdir()
    return base


def _setup_restore_new(base: Path) -> Path:
    root = _new_vault(base)
    assert run_cli("backup", str(base / "archive.zip"), "--path", str(root)).returncode == 0
    (base / "target").mkdir()
    return root


SCENARIOS = [
    Scenario(
        "record",
        _new_vault,
        lambda root, base: ["record", "gamma", "--path", str(root)],
        _old_or_new(lambda before: before | {"*"}),
    ),
    Scenario(
        "forget",
        _new_vault,
        lambda root, base: ["forget", sorted(ids(root))[0], "--path", str(root)],
        _old_or_new(lambda before: set(sorted(before)[1:])),
    ),
    Scenario(
        "rotate-key", _new_vault, lambda root, base: ["rotate-key", str(root)], _same_memories
    ),
    Scenario("migrate", _legacy_vault, lambda root, base: ["migrate", str(root)], _same_memories),
    Scenario(
        "record-on-legacy",
        _legacy_vault,
        lambda root, base: ["record", "after upgrade", "--path", str(root)],
        _old_or_new(lambda before: before | {"*"}),
    ),
    Scenario(
        "backup",
        _new_vault,
        lambda root, base: ["backup", str(base / "out" / "vault.zip"), "--path", str(root)],
        _backup_check,
    ),
    Scenario(
        "restore-new",
        _setup_restore_new,
        lambda root, base: ["restore", str(base / "archive.zip"), "--path", str(base / "target")],
        _restore_new_check,
    ),
    Scenario(
        "restore-force",
        _setup_restore_over,
        lambda root, base: ["restore", str(base / "archive.zip"), "--path", str(root), "--force"],
        _restore_over_check,
    ),
    Scenario("init", _setup_init, lambda root, base: ["init", str(base / "fresh")], _init_check),
    Scenario(
        "repair-legacy-rotation-database-moved",
        lambda base: copy_fixture("rotation-crash-4", base / "project"),
        lambda root, base: ["verify", "--repair", str(root)],
        _repair_check,
        known_before={
            memory["id"]
            for memory in fixture_info("rotation-crash-4")["fetch_before_rotation"]["memories"]
        },
    ),
    Scenario(
        "repair-legacy-rotation",
        lambda base: copy_fixture("rotation-crash-5", base / "project"),
        lambda root, base: ["verify", "--repair", str(root)],
        _repair_check,
        known_before={
            memory["id"]
            for memory in fixture_info("rotation-crash-5")["fetch_before_rotation"]["memories"]
        },
    ),
]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.name)
def test_killed_at_every_crash_point_the_vault_is_old_or_new(
    tmp_path: Path, scenario: Scenario
) -> None:
    _at_every_crash_point(tmp_path, scenario, "crash", CRASHED)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.name)
def test_interrupted_at_every_crash_point_the_vault_is_old_or_new(
    tmp_path: Path, scenario: Scenario
) -> None:
    """Ctrl+C runs exception handlers, which a kill does not; they must not undo a commit."""
    _at_every_crash_point(tmp_path, scenario, "interrupt", INTERRUPTED)


def _at_every_crash_point(tmp_path: Path, scenario: Scenario, mode: str, exit_code: int) -> None:
    template = tmp_path / "template"
    template.mkdir()
    template_root = scenario.setup(template)
    probe = tmp_path / "probe"
    copy_vault_tree(template, probe)
    probe_root = probe / template_root.relative_to(template)
    points = crash_points(scenario.args(probe_root, probe))
    for index, point in enumerate(points):
        base = tmp_path / f"crash-{index}"
        copy_vault_tree(template, base)
        root = base / template_root.relative_to(template)
        if scenario.known_before is not None:
            before = scenario.known_before
        else:
            before = ids(root) if (repository_dir(root)).exists() else set()
        args = scenario.args(root, base)
        result = drive(mode, *args, step=point)
        assert result.returncode == exit_code, (point, result.returncode, result.stderr)
        if mode == "interrupt":
            assert result.stderr.startswith("diarist: error: interrupted"), result.stderr
        try:
            _check_with_star(scenario.check, root, base, before)
        except AssertionError as exc:
            raise AssertionError(f"{mode} at {point}: {exc}") from exc
    assert len(points) >= 1


def _check_with_star(
    check: Callable[[Path, Path, set[str]], None], root: Path, base: Path, before: set[str]
) -> None:
    """Allow `"*"` in an expected set to stand for 'one new memory with any id'."""
    if not (repository_dir(root)).exists() and check not in (_restore_new_check, _init_check):
        raise AssertionError(f"vault disappeared at {root}")
    try:
        check(root, base, before)
        _then_a_write_finishes_recovery(root)
    except AssertionError:
        after = ids(root)
        new = after - before
        if before <= after and len(new) == 1 and check.__qualname__.startswith("_old_or_new"):
            assert_verifies(root)
            return
        raise


def _then_a_write_finishes_recovery(root: Path) -> None:
    """The next ordinary write finalizes whatever the crash left pending."""
    if not (repository_dir(root)).exists():
        return
    before = ids(root)
    result = run_cli("record", "after the crash", "--path", str(root))
    assert result.returncode == 0, result.stderr
    after = ids(root)
    assert before <= after and len(after - before) == 1
    storage = repository_dir(root)
    assert not (storage / "context.key.pending").exists()
    assert not list(storage.glob(".staging-*"))
    assert not list(storage.glob(".rotation-*"))
    assert_verifies(root)


def test_crash_points_cover_every_switch() -> None:
    """The protocol's named switch points are all reachable by the scenarios above."""
    source = "\n".join(path.read_text("utf-8") for path in (REPO / "src" / "diarist").glob("*.py"))
    for name in (
        "rotate.pending-key-written",
        "rotate.committed",
        "rotate.key-installed",
        "restore.pending-key-written",
        "restore.database-switched",
        "restore.key-installed",
        "migrate.backup-written",
        "install.renamed",
        "sqlite.before-commit",
    ):
        assert f'"{name}"' in source


def test_archive_written_by_a_killed_backup_is_never_published(tmp_path: Path) -> None:
    root = _new_vault(tmp_path)
    destination = tmp_path / "out" / "vault.zip"
    result = drive(
        "crash", "backup", str(destination), "--path", str(root), step=("backup.archive-written", 1)
    )
    assert result.returncode == CRASHED
    assert not destination.exists()
    leftovers = list(destination.parent.iterdir())
    assert leftovers and all(path.name.startswith(".vault.zip.") for path in leftovers)
    for leftover in leftovers:
        if leftover.is_file():
            with zipfile.ZipFile(leftover) as bundle:
                assert "context.key" in bundle.namelist()


@pytest.mark.skipif(IS_WINDOWS, reason="Windows publishes an archive with one rename")
def test_a_backup_killed_between_link_and_unlink_does_not_block_the_next(tmp_path: Path) -> None:
    """Killed after the archive got its final name and before its temporary name was removed.

    The archive is complete, but it also has a second name inside the killed
    backup's workspace, and that copy holds the key. The next backup to the
    same path must not blame a vault file for the second link, and once the
    leftover is ten minutes old it removes it, even when it then refuses to
    replace the archive.
    """
    root = _new_vault(tmp_path)
    destination = tmp_path / "out" / "vault.zip"
    killed = drive(
        "crash", "backup", str(destination), "--path", str(root), step=("publish.linked", 1)
    )
    assert killed.returncode == CRASHED
    assert destination.stat().st_nlink == 2

    hour_ago = time.time() - 3600
    for leftover in destination.parent.glob(".vault.zip.*"):
        for path in (leftover, *leftover.rglob("*")):
            os.utime(path, (hour_ago, hour_ago), follow_symlinks=False)
    again = run_cli("backup", str(destination), "--path", str(root))
    assert again.returncode == 1
    assert "already exists" in again.stderr
    assert not list(destination.parent.glob(".vault.zip.*"))
    assert destination.stat().st_nlink == 1

    fresh = tmp_path / "out" / "fresh.zip"
    killed = drive("crash", "backup", str(fresh), "--path", str(root), step=("publish.linked", 1))
    assert killed.returncode == CRASHED
    forced = run_cli("backup", str(fresh), "--path", str(root), "--force")
    assert forced.returncode == 0, forced.stderr
    target = tmp_path / "restored"
    assert run_cli("restore", str(fresh), "--path", str(target)).returncode == 0
    assert ids(target) == ids(root)


def test_the_interrupt_message_does_not_claim_more_than_is_true(tmp_path: Path) -> None:
    """Interrupted after the upgrade of a 1.0.0 vault and before the memory is stored.

    The vault is consistent, but the command did part of its work: the message
    must not say that nothing changed.
    """
    root = copy_fixture("schema-1.1", tmp_path / "project")
    result = drive(
        "interrupt",
        "record",
        "after upgrade",
        "--path",
        str(root),
        step=("migrate.committed", 1),
    )
    assert result.returncode == INTERRUPTED
    assert "changed nothing" not in result.stderr
    assert "status" in result.stderr
    status = json.loads(run_cli("status", str(root)).stdout)
    assert status["schema_version"] == "2.0"
    assert "after upgrade" not in run_cli("fetch", str(root)).stdout


def test_a_killed_automatic_backup_leaves_no_key_behind(tmp_path: Path) -> None:
    """The temporary archive of an automatic backup holds the key; the next writer removes it."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    result = drive("crash", "migrate", str(root), step=("backup.archive-written", 1))
    assert result.returncode == CRASHED
    backups = repository_dir(root) / "backups"
    assert [entry for entry in backups.iterdir() if entry.name.endswith(".tmp")]
    assert json.loads(run_cli("status", str(root)).stdout)["automatic_backups"] == []

    assert run_cli("migrate", str(root)).returncode == 0

    assert not [entry for entry in backups.iterdir() if entry.name.endswith(".tmp")]
    listed = json.loads(run_cli("status", str(root)).stdout)["automatic_backups"]
    assert len(listed) == 1 and listed[0].startswith("pre-migration-1.1-")
