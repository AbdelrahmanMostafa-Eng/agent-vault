"""Concurrency and crash-recovery protocol (defects C1, C2, H1, H5, M3).

These tests drive the public CLI in subprocesses against authentic on-disk
states captured from the 1.0.0 release (see tests/fixtures/v1.0.0).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from diarist import crypto, fs, legacy
from diarist.errors import RecoveryRequiredError
from diarist.storage import fetch_state, repository_dir
from tests.helpers import (
    copy_fixture,
    fixture_info,
    hold_vault_lock,
    memories_of,
    run_cli,
    tree_digest,
)

ROTATION_CRASHES = [
    "rotation-crash-1",
    "rotation-crash-2",
    "rotation-crash-3",
    "rotation-crash-4",
    "rotation-crash-5",
    "rotation-crash-6",
    "rotation-crash-7",
    "rotation-crash-truncated-old-db",
]

VAULT_FILES = ("context.db", "context.key", "context.db-wal", "old.db", "new.db", "live.db")


@pytest.mark.parametrize("command", ["fetch", "status", "verify"])
def test_readers_never_modify_a_vault_while_another_process_holds_the_lock(
    tmp_path: Path, command: str
) -> None:
    """C1: a reader must wait for the lock instead of 'recovering' a live rotation."""
    root = copy_fixture("rotation-crash-truncated-old-db", tmp_path / "project")
    storage = repository_dir(root)
    before = tree_digest(storage, only=VAULT_FILES)
    with hold_vault_lock(storage, exclusive=True):
        result = run_cli(command, str(root), env={"DIARIST_LOCK_TIMEOUT": "1"})
        during = tree_digest(storage, only=VAULT_FILES)
    assert during == before
    assert result.returncode == 1
    assert "busy" in result.stderr.lower()


@pytest.mark.parametrize("command", ["record", "rotate-key", "migrate", "restore"])
def test_writers_wait_for_the_lock_and_change_nothing(tmp_path: Path, command: str) -> None:
    """C1/H1/H5: mutating commands, including restore --force, must hold the lock."""
    root = copy_fixture("schema-1.0", tmp_path / "project")
    archive = tmp_path / "backup.zip"
    if command == "restore":
        source = copy_fixture("schema-1.1", tmp_path / "source")
        assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    storage = repository_dir(root)
    before = tree_digest(storage, only=VAULT_FILES)
    args = {
        "record": ("record", "blocked", "--path", str(root)),
        "rotate-key": ("rotate-key", str(root)),
        "migrate": ("migrate", str(root)),
        "restore": ("restore", str(archive), "--path", str(root), "--force"),
    }[command]
    with hold_vault_lock(storage, exclusive=False):
        result = run_cli(*args, env={"DIARIST_LOCK_TIMEOUT": "1"})
        during = tree_digest(storage, only=VAULT_FILES)
    assert during == before
    assert result.returncode == 1
    assert "busy" in result.stderr.lower()


def _logical_state(database: Path) -> tuple[object, ...]:
    connection = sqlite3.connect(database)
    try:
        tables = sorted(row[0] for row in connection.execute("SELECT name FROM sqlite_master"))
        rows = connection.execute(
            "SELECT id, created_at, payload FROM memories ORDER BY id"
        ).fetchall()
        version = (
            connection.execute("SELECT value FROM metadata WHERE key = 'schema_version'").fetchone()
            if "metadata" in tables
            else None
        )
    finally:
        connection.close()
    return tables, rows, version


@pytest.mark.parametrize("case", ["schema-1.0", "schema-1.1"])
def test_fetch_on_legacy_schema_never_migrates(tmp_path: Path, case: str) -> None:
    """H5: reads must not run a migration (a write transaction) on the read path.

    The schema-1.0 fixture carries a hot WAL that SQLite itself folds into the
    database file when the last connection closes, so for it the logical
    content (tables, rows, version) is compared; the schema-1.1 fixture has no
    WAL and must stay byte-for-byte identical.
    """
    root = copy_fixture(case, tmp_path / "project")
    storage = repository_dir(root)
    info = fixture_info(case)
    expected_ids = sorted(
        m["id"] for m in info.get("memories", info.get("fetch", {}).get("memories", []))
    )
    before_bytes = tree_digest(storage, only=("context.db", "context.key"))
    before_state = _logical_state(storage / "context.db")
    result = run_cli("fetch", str(root))
    assert sorted(m["id"] for m in memories_of(result)) == expected_ids
    assert _logical_state(storage / "context.db") == before_state
    if case == "schema-1.1":
        assert tree_digest(storage, only=("context.db", "context.key")) == before_bytes


@pytest.mark.parametrize("case", ROTATION_CRASHES)
def test_interrupted_1_0_0_rotation_recovers_to_a_complete_vault(tmp_path: Path, case: str) -> None:
    """C2/M3: every state a killed 1.0.0 rotate-key can leave must recover losslessly."""
    root = copy_fixture(case, tmp_path / "project")
    expected = fixture_info(case)["fetch_before_rotation"]
    first = run_cli("fetch", str(root))
    assert memories_of(first) == expected["memories"]
    again = run_cli("fetch", str(root))
    assert memories_of(again) == expected["memories"]
    assert not list((repository_dir(root)).glob(".rotation-*"))
    verified = run_cli("verify", str(root))
    if verified.returncode != 0:
        # When 1.0.0 got as far as swapping in the re-encrypted database, the
        # recovered vault inherits 1.0.0's stale search tokens (defect N1):
        # verify must say so and point at the repair.
        assert "search index" in verified.stderr and "verify --repair" in verified.stderr
        repaired = run_cli("verify", str(root), "--repair")
        assert repaired.returncode == 0, repaired.stderr
        verified = run_cli("verify", str(root))
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["memory_count"] == len(expected["memories"])
    decisions = [m for m in expected["memories"] if m["kind"] == "decision"]
    assert memories_of(run_cli("fetch", str(root), "--kind", "decision")) == decisions


def test_truncated_rotation_copy_cannot_replace_a_healthy_database(tmp_path: Path) -> None:
    """C2: a partial old.db must never be trusted over the live database."""
    root = copy_fixture("rotation-crash-truncated-old-db", tmp_path / "project")
    live = repository_dir(root) / "context.db"
    size_before = live.stat().st_size
    result = run_cli("status", str(root))
    assert result.returncode == 0, result.stderr
    assert live.stat().st_size == size_before


@pytest.mark.parametrize("unreadable", ["old.db", "old.key", "old.db-wal"])
def test_unreadable_rotation_candidate_keeps_all_copies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unreadable: str
) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    storage = repository_dir(root)
    rotation = storage / ".rotation-interrupted"
    fs.make_private_dir(rotation)
    shutil.copyfile(storage / "context.db", rotation / "old.db")
    fs.write_new_file(rotation / "old.key", (storage / "context.key").read_bytes())
    if unreadable.endswith("-wal"):
        (rotation / unreadable).touch()
    # The leftover now holds the only copy of one original memory.
    with closing(sqlite3.connect(storage / "context.db")) as connection:
        connection.execute("DELETE FROM memory_tags WHERE memory_id = 'fixture-0005'")
        connection.execute("DELETE FROM memories WHERE id = 'fixture-0005'")
        connection.commit()
    names = ("context.db", "context.key", "old.db", "old.key", "old.db-wal")
    before = tree_digest(storage, only=names)
    copyfile = shutil.copyfile
    read_key = fs.read_private_file

    def copy(source: Path, target: Path) -> Path:
        if source == rotation / unreadable:
            raise OSError("simulated read failure")
        return copyfile(source, target)

    def read(path: Path, label: str, *, max_bytes: int) -> bytes:
        if path == rotation / unreadable:
            raise PermissionError("simulated read denial")
        return read_key(path, label, max_bytes=max_bytes)

    monkeypatch.setattr(legacy.shutil, "copyfile", copy)
    monkeypatch.setattr(fs, "read_private_file", read)
    with pytest.raises(RecoveryRequiredError, match="read"):
        fetch_state(root)
    assert tree_digest(storage, only=names) == before


@pytest.mark.parametrize(
    "failure", [OSError("storage unavailable"), sqlite3.OperationalError("disk I/O error")]
)
def test_rotation_preserves_sources_on_probe_io_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    root = copy_fixture("rotation-crash-5", tmp_path / "project")
    storage = repository_dir(root)
    before = tree_digest(storage, only=VAULT_FILES + ("old.key", "new.key", "context.key"))

    def cannot_verify(connection: sqlite3.Connection) -> list[str]:
        raise failure

    monkeypatch.setattr(legacy.db, "integrity_problems", cannot_verify)
    with pytest.raises(RecoveryRequiredError, match="Unable to read"):
        fetch_state(root)
    assert tree_digest(storage, only=VAULT_FILES + ("old.key", "new.key", "context.key")) == before


def test_rotation_keeps_a_database_whose_key_is_missing(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    other = copy_fixture("rotated-1.1", tmp_path / "other")
    storage = repository_dir(root)
    rotation = storage / ".rotation-interrupted"
    fs.make_private_dir(rotation)
    shutil.copyfile(repository_dir(other) / "context.db", rotation / "new.db")
    names = ("context.db", "context.key", "new.db")
    before = tree_digest(storage, only=names)
    with pytest.raises(RecoveryRequiredError, match="available keys"):
        fetch_state(root)
    assert tree_digest(storage, only=names) == before


@pytest.mark.parametrize("field,value", [("content", "different text"), ("source", "other.md")])
def test_rotation_with_conflicting_memories_preserves_both_versions(
    tmp_path: Path, field: str, value: str
) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    storage = repository_dir(root)
    rotation = storage / ".rotation-interrupted"
    fs.make_private_dir(rotation)
    alternative = rotation / "old.db"
    shutil.copyfile(storage / "context.db", alternative)
    master = crypto.load_key(storage / "context.key")
    with closing(sqlite3.connect(alternative)) as connection:
        memory_id, payload = connection.execute(
            "SELECT id, payload FROM memories LIMIT 1"
        ).fetchone()
        memory = json.loads(crypto.decrypt(master, payload))
        assert memory[field] != value
        memory[field] = value
        connection.execute(
            "UPDATE memories SET payload = ? WHERE id = ?",
            (crypto.encrypt(master, json.dumps(memory)), memory_id),
        )
        connection.commit()
    names = ("context.db", "context.key", "old.db")
    before = tree_digest(storage, only=names)
    with pytest.raises(RecoveryRequiredError, match="disagree"):
        fetch_state(root)
    assert tree_digest(storage, only=names) == before


def test_interrupted_1_0_0_restore_is_reported_and_init_refuses(tmp_path: Path) -> None:
    """H1: with the data only in .agentvault.previous-*, init must not create a new vault."""
    root = copy_fixture("restore-crash", tmp_path / "project")
    status = run_cli("status", str(root))
    assert status.returncode == 0, status.stderr
    report = json.loads(status.stdout)
    assert report["initialized"] is False
    assert report["interrupted_restore"]
    init = run_cli("init", str(root))
    assert init.returncode == 1
    assert "interrupted" in init.stderr.lower()
    assert not (repository_dir(root)).exists()


def test_interrupted_1_0_0_restore_can_be_repaired(tmp_path: Path) -> None:
    """H1: verify --repair puts the last known-good vault back."""
    root = copy_fixture("restore-crash", tmp_path / "project")
    expected = fixture_info("restore-crash")["fetch_before_restore"]
    fetch = run_cli("fetch", str(root))
    assert fetch.returncode == 1
    assert "verify --repair" in fetch.stderr
    repaired = run_cli("verify", str(root), "--repair")
    assert repaired.returncode == 0, repaired.stderr
    assert memories_of(run_cli("fetch", str(root))) == expected["memories"]
    assert not list(root.glob(".agentvault.previous-*"))


def test_a_killed_probe_of_1_0_0_restore_leftovers_is_cleaned_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The probe copies a database next to the vault; a killed repair must not leave it forever."""
    import os
    import time

    import diarist.legacy as legacy_module
    import diarist.vault as vault_module

    root = copy_fixture("restore-crash", tmp_path / "project")
    before = {entry.name for entry in root.iterdir()}

    def killed(*args: object, **kwargs: object) -> None:
        raise SystemExit("killed while probing")

    with monkeypatch.context() as context:
        context.setattr(legacy_module, "probe_pair", killed)
        # A killed process leaves the directory, and the OS releases its lock.
        context.setattr(legacy_module, "discard_root_temp_dir", vault_module._stop_building)
        with pytest.raises(SystemExit):
            legacy_module.recover_restore(root)
    left = [entry for entry in root.iterdir() if entry.name not in before]
    assert left, "the kill should leave the probe directory behind"
    status = json.loads(run_cli("status", str(root)).stdout)
    assert {entry.name for entry in left} <= set(status["incomplete_initializations"])
    long_ago = time.time() - 3600
    for entry in left:
        for path in (entry, entry / ".operation.lock"):
            if path.exists():
                os.utime(path, (long_ago, long_ago))
    repaired = run_cli("verify", "--repair", str(root))
    assert repaired.returncode == 0, repaired.stderr
    assert not any(entry.exists() for entry in left)
