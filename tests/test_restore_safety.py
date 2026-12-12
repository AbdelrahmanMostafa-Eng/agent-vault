"""Restore decides everything before it switches the vault.

A restore either installs exactly the archive's memories in a vault that passes
`verify`, or leaves the existing vault as it was. Nothing left by the vault being
replaced (including Agent-Vault 1.0.0 rotation leftovers) may act on the
restored one afterwards.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from diarist.storage import repository_dir
from tests.conftest import sql
from tests.helpers import copy_fixture, memories_of, restrict_tree, run_cli, tree_digest


def _ids(root: Path) -> set[str]:
    result = run_cli("fetch", str(root))
    assert result.returncode == 0, result.stderr
    return {memory["id"] for memory in memories_of(result)}


def _ambiguous_1_0_0_rotation(root: Path) -> None:
    """Give a schema-1.1 fixture vault a 1.0.0 rotation leftover that disagrees with it."""
    storage = repository_dir(root)
    journal = storage / ".rotation-ambiguous"
    journal.mkdir(mode=0o700)
    shutil.copy2(storage / "context.db", journal / "old.db")
    shutil.copy2(storage / "context.key", journal / "old.key")
    sql(root, "DELETE FROM memory_tags WHERE memory_id = 'fixture-0005'")
    sql(root, "DELETE FROM memories WHERE id = 'fixture-0005'")
    with sqlite3.connect(journal / "old.db") as connection:
        connection.execute("DELETE FROM memory_tags WHERE memory_id = 'fixture-0001'")
        connection.execute("DELETE FROM memories WHERE id = 'fixture-0001'")
    connection.close()
    restrict_tree(journal)


def _archive_without(tmp_path: Path, removed: tuple[str, ...]) -> tuple[Path, set[str]]:
    source = copy_fixture("schema-1.1", tmp_path / "archive-source")
    for memory_id in removed:
        sql(source, "DELETE FROM memory_tags WHERE memory_id = ?", (memory_id,))
        sql(source, "DELETE FROM memories WHERE id = ?", (memory_id,))
    archive = tmp_path / "archive.zip"
    result = run_cli("backup", str(archive), "--path", str(source))
    assert result.returncode == 0, result.stderr
    return archive, _ids(source)


def test_restore_force_replaces_a_vault_with_unresolved_1_0_0_leftovers(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    _ambiguous_1_0_0_rotation(root)
    refused = run_cli("fetch", str(root))
    assert refused.returncode == 1 and "restore from a verified backup" in refused.stderr
    archive, archive_ids = _archive_without(tmp_path, ("fixture-0001", "fixture-0002"))

    result = run_cli("restore", str(archive), "--path", str(root), "--force")

    assert result.returncode == 0, result.stderr
    assert _ids(root) == archive_ids
    assert run_cli("verify", str(root)).returncode == 0
    storage = repository_dir(root)
    assert not list(storage.glob(".rotation-*"))
    report = json.loads(result.stdout)
    kept = Path(report["previous_vault_leftovers"])
    assert kept.parent == storage / "backups"
    assert (kept / ".rotation-ambiguous" / "old.db").is_file()
    # A later write does not resurrect anything from the replaced vault.
    assert run_cli("record", "after restore", "--path", str(root)).returncode == 0
    assert archive_ids < _ids(root)


def test_stale_1_0_0_leftovers_never_replace_a_current_vault(tmp_path: Path) -> None:
    """Leftovers next to a schema 2.0 database predate it; they are moved aside, not installed."""
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    assert run_cli("record", "current", "--path", str(root)).returncode == 0
    current = _ids(root)
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    journal = repository_dir(root) / ".rotation-stale"
    journal.mkdir(mode=0o700)
    shutil.copy2(repository_dir(legacy) / "context.db", journal / "old.db")
    shutil.copy2(repository_dir(legacy) / "context.key", journal / "old.key")
    restrict_tree(journal)

    result = run_cli("fetch", str(root))

    assert result.returncode == 0, result.stderr
    assert {memory["id"] for memory in memories_of(result)} == current
    assert "1.0.0" in result.stderr
    assert not journal.exists()
    moved = list((repository_dir(root) / "backups").glob("stale-1.0.0-*/.rotation-stale/old.db"))
    assert len(moved) == 1
    assert run_cli("verify", str(root)).returncode == 0


def _rewrite_archive(archive: Path, change: Callable[[sqlite3.Connection], None]) -> None:
    """Change the database inside an archive and keep its manifest consistent."""
    work = archive.parent / "rewrite"
    work.mkdir()
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(work)
    connection = sqlite3.connect(work / "context.db")
    with connection:
        change(connection)
    connection.close()
    manifest = json.loads((work / "manifest.json").read_text("utf-8"))
    manifest["database_sha256"] = hashlib.sha256((work / "context.db").read_bytes()).hexdigest()
    (work / "manifest.json").write_text(json.dumps(manifest), "utf-8")
    archive.unlink()
    with zipfile.ZipFile(archive, "w") as bundle:
        for name in ("manifest.json", "context.db", "context.key"):
            bundle.write(work / name, name)


def test_restore_rebuilds_derived_data_before_switching(tmp_path: Path) -> None:
    """An archive whose index disagrees with its payloads is restored with a correct index."""
    source = tmp_path / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    for text, kind in (("one", "decision"), ("two", "fact")):
        recorded = run_cli("record", text, "--kind", kind, "--tag", "t", "--path", str(source))
        assert recorded.returncode == 0, recorded.stderr
    archive = tmp_path / "archive.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    _rewrite_archive(
        archive,
        lambda connection: (
            connection.execute("UPDATE memories SET sort_key = '0000-00-00T00:00:00.000000Z'"),
            connection.execute("UPDATE memories SET kind_token = 'stale'"),
            connection.execute("DELETE FROM memory_tags"),
        ),
    )
    target = tmp_path / "target"
    target.mkdir()
    assert run_cli("init", str(target)).returncode == 0
    assert run_cli("record", "existing", "--path", str(target)).returncode == 0

    result = run_cli("restore", str(archive), "--path", str(target), "--force")

    assert result.returncode == 0, result.stderr
    assert run_cli("verify", str(target)).returncode == 0
    assert _ids(target) == _ids(source)
    decisions = memories_of(run_cli("fetch", str(target), "--kind", "decision", "--tag", "t"))
    assert [memory["content"] for memory in decisions] == ["one"]


def test_restore_that_fails_verification_leaves_the_vault_untouched(tmp_path: Path) -> None:
    """Every check runs on the staged copy; a failure changes nothing in the vault.

    (A guard rather than a reproduction: this particular damage was already
    caught before the switch. The index case above is the one that was not.)
    """
    source = tmp_path / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    assert run_cli("record", "one", "--path", str(source)).returncode == 0
    archive = tmp_path / "archive.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    # A row whose timestamp column disagrees with the authenticated payload.
    _rewrite_archive(
        archive,
        lambda connection: connection.execute(
            "UPDATE memories SET created_at = '2000-01-01T00:00:00Z'"
        ),
    )
    target = tmp_path / "target"
    target.mkdir()
    assert run_cli("init", str(target)).returncode == 0
    assert run_cli("record", "existing", "--path", str(target)).returncode == 0
    before = tree_digest(repository_dir(target), only=("context.db", "context.key"))

    result = run_cli("restore", str(archive), "--path", str(target), "--force")

    assert result.returncode == 1
    assert "timestamp is inconsistent" in result.stderr
    assert tree_digest(repository_dir(target), only=("context.db", "context.key")) == before
    assert not (repository_dir(target) / "backups").exists() or not list(
        (repository_dir(target) / "backups").iterdir()
    )


def test_an_archive_with_an_extra_table_constraint_is_refused(tmp_path: Path) -> None:
    """Restore installs only databases whose every table is the one Diarist creates."""
    source = tmp_path / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    assert run_cli("record", "one", "--path", str(source)).returncode == 0
    archive = tmp_path / "archive.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0

    def add_check(connection: sqlite3.Connection) -> None:
        connection.executescript(
            """
            PRAGMA foreign_keys = OFF;
            CREATE TABLE memories_checked (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                sort_key TEXT NOT NULL,
                kind_token TEXT NOT NULL,
                payload BLOB NOT NULL CHECK (length(payload) < 1000)
            );
            INSERT INTO memories_checked SELECT * FROM memories;
            DROP TABLE memories;
            ALTER TABLE memories_checked RENAME TO memories;
            CREATE INDEX memories_sort_idx ON memories(sort_key DESC, id DESC);
            CREATE INDEX memories_kind_token_idx ON memories(kind_token);
            """
        )

    _rewrite_archive(archive, add_check)
    target = tmp_path / "target"

    result = run_cli("restore", str(archive), "--path", str(target))

    assert result.returncode == 1
    assert "layout does not match schema 2.0" in result.stderr
    assert not (repository_dir(target)).exists()


def test_repair_never_removes_a_vault_that_is_still_being_built(tmp_path: Path) -> None:
    """A slow restore or init holds its directory's lock; age alone is not abandonment."""
    import os
    import time

    from diarist.vault import discard_root_temp_dir, make_root_temp_dir

    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    long_ago = time.time() - 3600
    building = make_root_temp_dir(root)
    abandoned = root / ".diarist.tmp-0123456789abcdef0123456789abcdef"
    abandoned.mkdir(mode=0o700)
    try:
        for path in (building, building / ".operation.lock", abandoned):
            os.utime(path, (long_ago, long_ago))

        repaired = run_cli("verify", "--repair", str(root))

        assert repaired.returncode == 0, repaired.stderr
        assert building.exists(), "a directory still being built was removed"
        assert not abandoned.exists()
    finally:
        discard_root_temp_dir(building)
    assert not building.exists()


def test_a_write_right_after_a_restore_does_not_turn_it_into_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Everything is verified before the switch; another agent may write right after it."""
    import diarist.lifecycle as lifecycle_module
    from diarist.lifecycle import restore
    from diarist.storage import add_memory
    from tests.conftest import make_memory

    source = tmp_path / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    assert run_cli("record", "from the archive", "--path", str(source)).returncode == 0
    archive = tmp_path / "archive.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    target = tmp_path / "target"
    target.mkdir()
    assert run_cli("init", str(target)).returncode == 0

    for name in ("_restore_new", "_restore_over"):
        original = getattr(lifecycle_module, name)

        def then_another_agent_writes(  # type: ignore[no-untyped-def]
            *args: object, _original=original, _name=name, **kwargs: object
        ):
            outcome = _original(*args, **kwargs)
            vault = target if _name == "_restore_over" else tmp_path / "fresh"
            add_memory(vault, make_memory(f"written-by-another-agent-{_name}"))
            return outcome

        monkeypatch.setattr(lifecycle_module, name, then_another_agent_writes)

    replaced = restore(target, archive, overwrite=True)
    assert replaced["status"] == "restored" and "previous_vault_backup" in replaced
    fresh = restore(tmp_path / "fresh", archive)
    assert fresh["status"] == "restored"


@pytest.mark.parametrize("live,pending", [(True, False), (False, True), (True, True)])
def test_force_restore_preserves_surviving_keys_without_database(
    tmp_path: Path, live: bool, pending: bool
) -> None:
    from diarist import fs
    from diarist.crypto import create_key
    from diarist.vault import VaultPaths

    archive, expected_ids = _archive_without(tmp_path, ())
    target = tmp_path / "damaged"
    target.mkdir()
    paths = VaultPaths(target)
    fs.make_private_dir(paths.storage)
    for present, path in ((live, paths.key), (pending, paths.pending_key)):
        if present:
            create_key(path)
    Path(f"{paths.db}-wal").write_bytes(b"surviving journal bytes")
    before = tree_digest(paths.storage)
    result = run_cli("restore", str(archive), "--path", str(target), "--force")
    assert result.returncode == 0, result.stderr
    saved = Path(json.loads(result.stdout)["previous_vault_backup"])
    assert saved.parent == paths.backups
    assert tree_digest(saved) == before
    assert all(fs.permission_problem(saved / name) is None for name in before)
    assert _ids(target) == expected_ids
    assert run_cli("verify", str(target)).returncode == 0


def test_force_restore_refuses_to_replace_a_nonregular_key(tmp_path: Path) -> None:
    from diarist.vault import VaultPaths

    archive, _ = _archive_without(tmp_path, ())
    target = tmp_path / "damaged"
    paths = VaultPaths(target)
    paths.key.mkdir(parents=True)
    result = run_cli("restore", str(archive), "--path", str(target), "--force")
    assert result.returncode == 1
    assert "non-regular vault file" in result.stderr
    assert paths.key.is_dir() and not paths.db.exists()


def test_force_restore_into_empty_storage_reports_no_previous_backup(tmp_path: Path) -> None:
    from diarist.vault import VaultPaths

    archive, expected_ids = _archive_without(tmp_path, ())
    target = tmp_path / "empty"
    VaultPaths(target).storage.mkdir(parents=True)
    result = run_cli("restore", str(archive), "--path", str(target), "--force")
    assert result.returncode == 0, result.stderr
    assert "previous_vault_backup" not in json.loads(result.stdout)
    assert _ids(target) == expected_ids


def test_saved_directories_are_reported_like_archives(tmp_path: Path) -> None:
    """A replaced vault that could not be verified is saved as a directory holding its key."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    sql(root, "UPDATE memories SET payload = 'damaged' WHERE id = 'fixture-0002'")
    archive, _ = _archive_without(tmp_path, ("fixture-0001",))
    restored = run_cli("restore", str(archive), "--path", str(root), "--force")
    assert restored.returncode == 0, restored.stderr
    saved = {
        Path(value).name
        for key, value in json.loads(restored.stdout).items()
        if key.startswith("previous_vault")
    }
    assert saved and all((repository_dir(root) / "backups" / name).is_dir() for name in saved)

    listed = set(json.loads(run_cli("status", str(root)).stdout)["automatic_backups"])
    assert saved <= listed
    memory_id = memories_of(run_cli("fetch", str(root)))[0]["id"]
    forgotten = json.loads(run_cli("forget", memory_id, "--path", str(root)).stdout)
    assert saved <= set(forgotten["automatic_backups"])


def _failing_removal(monkeypatch: pytest.MonkeyPatch, prefix: str) -> None:
    from diarist import fs

    real_remove = fs.remove_tree

    def busy(path: Path) -> None:
        if path.name.startswith(prefix):
            raise OSError(16, "Device or resource busy", str(path))
        real_remove(path)

    monkeypatch.setattr(fs, "remove_tree", busy)


def test_a_finished_restore_is_reported_even_if_its_staging_copy_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from diarist.lifecycle import restore

    source, target = tmp_path / "source", tmp_path / "target"
    for root, text in ((source, "from-archive"), (target, "replaced")):
        root.mkdir()
        assert run_cli("init", str(root)).returncode == 0
        assert run_cli("record", text, "--path", str(root)).returncode == 0
    archive = tmp_path / "a.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    _failing_removal(monkeypatch, ".staging-")
    result = restore(target, archive, overwrite=True)
    assert result["status"] == "restored" and result["previous_vault_backup"]
    monkeypatch.undo()
    assert [m["content"] for m in memories_of(run_cli("fetch", str(target)))] == ["from-archive"]
    assert run_cli("record", "next", "--path", str(target)).returncode == 0
    assert not list((repository_dir(target)).glob(".staging-*"))  # the next writer removed it


def test_a_failed_restore_reports_its_own_error_not_the_cleanup_s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from diarist.errors import LifecycleError
    from diarist.lifecycle import restore

    damaged = tmp_path / "damaged.zip"
    damaged.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    _failing_removal(monkeypatch, ".diarist.tmp-")
    with pytest.raises(LifecycleError, match="Backup archive"):
        restore(tmp_path / "new", damaged)


def test_a_migration_with_a_verified_backup_survives_a_cleanup_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from diarist.lifecycle import migrate

    root = copy_fixture("schema-1.1", tmp_path / "project")
    _failing_removal(monkeypatch, ".staging-snapshot-")
    result = migrate(root)
    assert result["status"] == "migrated", result
    assert list((repository_dir(root) / "backups").glob("pre-migration-*.zip"))
