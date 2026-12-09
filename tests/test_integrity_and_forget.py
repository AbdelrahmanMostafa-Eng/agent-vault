"""Row identity binding (H4) and `forget` (deleting a memory recorded by mistake)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from diarist.storage import repository_dir
from tests.helpers import copy_fixture, fixture_info, memories_of, run_cli


def _payloads(database: Path) -> dict[str, bytes]:
    with closing(sqlite3.connect(database)) as connection:
        return {row[0]: row[1] for row in connection.execute("SELECT id, payload FROM memories")}


def _edit(database: Path, *statements: tuple[str, tuple[object, ...]]) -> None:
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("PRAGMA foreign_keys = OFF")
        for statement, params in statements:
            connection.execute(statement, params)
        connection.commit()


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    for text in ("first secret", "second secret", "third secret"):
        assert run_cli("record", text, "--tag", "t", "--path", str(root)).returncode == 0
    return root


def _ids(root: Path) -> list[str]:
    return [memory["id"] for memory in memories_of(run_cli("fetch", str(root)))]


@pytest.mark.parametrize("case", ["current", "legacy"])
def test_verify_detects_a_changed_row_id(tmp_path: Path, vault: Path, case: str) -> None:
    """H4: 1.0.0's verify passed after a row's id was changed."""
    root = vault if case == "current" else copy_fixture("schema-1.1", tmp_path / "legacy")
    database = repository_dir(root) / "context.db"
    victim = _ids(root)[0]
    _edit(
        database,
        ("UPDATE memories SET id = 'renamed-row' WHERE id = ?", (victim,)),
        ("UPDATE memory_tags SET memory_id = 'renamed-row' WHERE memory_id = ?", (victim,)),
    )
    result = run_cli("verify", str(root))
    assert result.returncode == 1
    assert "identifier sealed in its encrypted payload" in result.stderr


def test_verify_detects_swapped_payloads(vault: Path) -> None:
    database = repository_dir(vault) / "context.db"
    first, second = _ids(vault)[:2]
    payloads = _payloads(database)
    _edit(
        database,
        ("UPDATE memories SET payload = ? WHERE id = ?", (payloads[second], first)),
        ("UPDATE memories SET payload = ? WHERE id = ?", (payloads[first], second)),
    )
    result = run_cli("verify", str(vault))
    assert result.returncode == 1 and "identifier sealed" in result.stderr
    fetch = run_cli("fetch", str(vault))
    assert fetch.returncode == 1 and "identifier sealed" in fetch.stderr


def test_verify_detects_a_duplicated_row(vault: Path) -> None:
    database = repository_dir(vault) / "context.db"
    original = _ids(vault)[0]
    _edit(
        database,
        (
            "INSERT INTO memories (id, created_at, sort_key, kind_token, payload) "
            "SELECT 'copy-of-row', created_at, sort_key, kind_token, payload FROM memories "
            "WHERE id = ?",
            (original,),
        ),
    )
    result = run_cli("verify", str(vault))
    assert result.returncode == 1 and "identifier sealed" in result.stderr


def test_verify_detects_an_altered_payload(vault: Path) -> None:
    database = repository_dir(vault) / "context.db"
    victim = _ids(vault)[0]
    payload = bytearray(_payloads(database)[victim])
    payload[60] ^= 0x01
    _edit(database, ("UPDATE memories SET payload = ? WHERE id = ?", (bytes(payload), victim)))
    result = run_cli("verify", str(vault))
    assert result.returncode == 1 and "failed integrity verification" in result.stderr


def test_forget_removes_the_memory_its_index_rows_and_its_bytes(vault: Path) -> None:
    database = repository_dir(vault) / "context.db"
    victim = _ids(vault)[1]
    ciphertext = _payloads(database)[victim]
    result = run_cli("forget", victim, "--path", str(vault))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "forgotten" and report["memory_count"] == 2
    assert "Backups made earlier" in report["note"]
    assert victim not in _ids(vault)
    with closing(sqlite3.connect(database)) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM memory_tags WHERE memory_id = ?", (victim,)
            ).fetchone()[0]
            == 0
        )
    raw = database.read_bytes()
    assert ciphertext not in raw
    assert ciphertext[20:80] not in raw
    assert not Path(f"{database}-journal").exists()
    assert run_cli("verify", str(vault)).returncode == 0


def test_forget_reports_unknown_and_invalid_ids(vault: Path) -> None:
    missing = run_cli("forget", "no-such-id", "--path", str(vault))
    assert missing.returncode == 1 and "No memory with id" in missing.stderr
    invalid = run_cli("forget", "../../etc", "--path", str(vault))
    assert invalid.returncode == 1 and "unsupported characters" in invalid.stderr


def test_forget_works_on_a_corrupted_memory(vault: Path) -> None:
    """A row that no longer decrypts can still be removed."""
    database = repository_dir(vault) / "context.db"
    victim = _ids(vault)[0]
    _edit(database, ("UPDATE memories SET payload = ? WHERE id = ?", (b"garbage", victim)))
    assert run_cli("fetch", str(vault)).returncode == 1
    assert run_cli("forget", victim, "--path", str(vault)).returncode == 0
    assert len(_ids(vault)) == 2


def test_forget_lists_automatic_backups_that_still_hold_the_memory(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    # The upgrade writes the automatic pre-migration backup; forget itself no
    # longer upgrades a 1.0.0 vault (see the damaged-memory test below).
    assert run_cli("migrate", str(root)).returncode == 0
    result = run_cli("forget", "fixture-0003", "--path", str(root))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert len(report["automatic_backups"]) == 1
    assert report["automatic_backups"][0].startswith("pre-migration-1.1-")


def test_rotation_leaves_no_ciphertext_under_the_old_key(vault: Path) -> None:
    database = repository_dir(vault) / "context.db"
    old_payloads = _payloads(database)
    old_key = (repository_dir(vault) / "context.key").read_bytes()
    assert run_cli("rotate-key", str(vault)).returncode == 0
    raw = database.read_bytes()
    for payload in old_payloads.values():
        assert payload[20:80] not in raw
    assert (repository_dir(vault) / "context.key").read_bytes() != old_key
    assert not (repository_dir(vault) / "context.key.pending").exists()
    assert len(_ids(vault)) == 3


def _rebuild_without_constraints(root: Path, table: str) -> None:
    """Recreate a table with the same columns but no PRIMARY KEY or REFERENCES."""
    database = repository_dir(root) / "context.db"
    connection = sqlite3.connect(database)
    try:
        columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
        indexes = [
            row[0]
            for row in connection.execute(
                "SELECT sql FROM sqlite_master"
                " WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL",
                (table,),
            )
        ]
        connection.executescript(
            f"""
            PRAGMA foreign_keys = OFF;
            BEGIN;
            CREATE TABLE {table}_loose ({", ".join(columns)});
            INSERT INTO {table}_loose SELECT * FROM {table};
            DROP TABLE {table};
            ALTER TABLE {table}_loose RENAME TO {table};
            {"".join(f"{statement};" for statement in indexes)}
            COMMIT;
            """
        )
    finally:
        connection.close()


@pytest.mark.parametrize("table", ["memories", "memory_tags"])
def test_a_table_without_its_key_constraints_is_refused(tmp_path: Path, table: str) -> None:
    """Without the PRIMARY KEY, rows can be duplicated; verify must not call that vault ok."""
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    assert (
        run_cli(
            "record", "once", "--kind", "decision", "--tag", "t", "--path", str(root)
        ).returncode
        == 0
    )
    _rebuild_without_constraints(root, table)
    connection = sqlite3.connect(repository_dir(root) / "context.db")
    with connection:
        connection.execute(f"INSERT INTO {table} SELECT * FROM {table}")
    connection.close()

    verified = run_cli("verify", str(root))
    fetched = run_cli("fetch", str(root), "--kind", "decision")

    assert verified.returncode == 1, verified.stdout
    assert "layout" in verified.stderr
    assert fetched.returncode == 1


@pytest.mark.parametrize("case", ["schema-1.0", "schema-1.1"])
def test_forget_removes_a_damaged_memory_from_a_1_0_0_vault(tmp_path: Path, case: str) -> None:
    """The documented remedy must work before the vault can be upgraded.

    Every write upgrades a 1.0.0 vault first, and the upgrade refuses while any
    memory fails to decrypt; forget must not depend on it.
    """
    root = copy_fixture(case, tmp_path / "project")
    database = repository_dir(root) / "context.db"
    with closing(sqlite3.connect(database)) as connection, connection:
        payload = connection.execute(
            "SELECT payload FROM memories WHERE id = 'fixture-0001'"
        ).fetchone()[0]
        damaged = bytearray(payload.encode() if isinstance(payload, str) else payload)
        damaged[40] = ord("A") if damaged[40] != ord("A") else ord("B")
        value = bytes(damaged).decode() if isinstance(payload, str) else bytes(damaged)
        connection.execute("UPDATE memories SET payload = ? WHERE id = 'fixture-0001'", (value,))
    assert run_cli("fetch", str(root)).returncode == 1

    forgotten = run_cli("forget", "fixture-0001", "--path", str(root))

    assert forgotten.returncode == 0, forgotten.stderr
    info = fixture_info(case)
    expected = {m["id"] for m in info.get("fetch", info)["memories"]} - {"fixture-0001"}
    assert json.loads(forgotten.stdout)["memory_count"] == len(expected)
    assert {memory["id"] for memory in memories_of(run_cli("fetch", str(root)))} == expected
    assert run_cli("record", "after forget", "--path", str(root)).returncode == 0
    assert run_cli("verify", str(root)).returncode == 0


def test_a_1_0_0_vault_with_a_stale_index_can_still_be_backed_up(tmp_path: Path) -> None:
    """1.0.0's own rotate-key left stale tokens; 1.1 does not use them for such vaults.

    The repair upgrades the vault for good, so backing up the old format first
    must still be possible; the stale index is reported as a warning.
    """
    root = copy_fixture("rotated-1.1", tmp_path / "project")
    verified = run_cli("verify", str(root))
    assert verified.returncode == 1 and "search index" in verified.stderr
    archive = tmp_path / "before-upgrade.zip"
    result = run_cli("backup", str(archive), "--path", str(root))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["format_version"] == "1"
    assert any("search index" in warning for warning in report["warnings"])
    restored = run_cli("restore", str(archive), "--path", str(tmp_path / "restored"))
    assert restored.returncode == 0, restored.stderr
    assert run_cli("verify", str(tmp_path / "restored")).returncode == 0
