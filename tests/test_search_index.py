"""Search index integrity and key separation (defects H3, M4, N1)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from diarist.storage import repository_dir
from tests.helpers import copy_fixture, fixture_info, memories_of, run_cli


def _ids(memories: list[dict[str, object]]) -> list[object]:
    return [memory["id"] for memory in memories]


def test_filters_still_work_on_a_vault_rotated_by_1_0_0(tmp_path: Path) -> None:
    """N1: 1.0.0 rotate-key left kind/tag tokens under the old key; filters must still work."""
    root = copy_fixture("rotated-1.1", tmp_path / "project")
    expected = fixture_info("rotated-1.1")["fetch"]["memories"]
    decisions = [m for m in expected if m["kind"] == "decision"]
    architecture = [m for m in expected if "architecture" in m["tags"]]
    assert decisions and architecture
    assert memories_of(run_cli("fetch", str(root), "--kind", "decision")) == decisions
    assert memories_of(run_cli("fetch", str(root), "--tag", "architecture")) == architecture


def test_verify_reports_stale_tokens_and_repair_rebuilds_them(tmp_path: Path) -> None:
    """N1: verify must not report ok while the search index is unusable."""
    root = copy_fixture("rotated-1.1", tmp_path / "project")
    expected = fixture_info("rotated-1.1")["fetch"]["memories"]
    verified = run_cli("verify", str(root))
    assert verified.returncode == 1
    assert "search index" in verified.stderr
    repaired = run_cli("verify", str(root), "--repair")
    assert repaired.returncode == 0, repaired.stderr
    report = json.loads(repaired.stdout)
    assert report["schema_version"] == "2.0"
    assert any("migrated" in action for action in report["repaired"])
    decisions = [m for m in expected if m["kind"] == "decision"]
    assert memories_of(run_cli("fetch", str(root), "--kind", "decision")) == decisions


def _break_index(database: Path) -> None:
    connection = sqlite3.connect(database)
    connection.execute("DELETE FROM memory_tags")
    connection.execute("UPDATE memories SET kind_token = 'corrupt'")
    connection.commit()
    connection.close()


def test_verify_detects_a_damaged_legacy_index_and_repair_fixes_it(tmp_path: Path) -> None:
    """H3 on a 1.0.0 vault: verify ok while --tag/--kind found nothing."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    expected = fixture_info("schema-1.1")["fetch"]["memories"]
    _break_index(repository_dir(root) / "context.db")
    verified = run_cli("verify", str(root))
    assert verified.returncode == 1
    assert "search index" in verified.stderr and "verify --repair" in verified.stderr
    assert run_cli("verify", str(root), "--repair").returncode == 0
    tagged = [m for m in expected if "architecture" in m["tags"]]
    assert memories_of(run_cli("fetch", str(root), "--tag", "architecture")) == tagged
    assert run_cli("verify", str(root)).returncode == 0


def _new_vault(root: Path) -> None:
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    for kind, tag in (("decision", "storage"), ("fact", "fact"), ("note", "storage")):
        result = run_cli(
            "record", f"{kind} memory", "--kind", kind, "--tag", tag, "--path", str(root)
        )
        assert result.returncode == 0, result.stderr


def test_verify_detects_a_damaged_index_on_a_current_vault(tmp_path: Path) -> None:
    """H3 on schema 2.0: deleted tag rows and corrupted kind tokens are found and repaired."""
    root = tmp_path / "project"
    _new_vault(root)
    before = memories_of(run_cli("fetch", str(root), "--tag", "storage"))
    _break_index(repository_dir(root) / "context.db")
    assert memories_of(run_cli("fetch", str(root), "--tag", "storage")) == []
    verified = run_cli("verify", str(root))
    assert verified.returncode == 1 and "search index" in verified.stderr
    repaired = run_cli("verify", str(root), "--repair")
    assert repaired.returncode == 0, repaired.stderr
    assert memories_of(run_cli("fetch", str(root), "--tag", "storage")) == before


def test_fetch_refuses_rows_the_index_attributes_to_the_wrong_kind(tmp_path: Path) -> None:
    """H3: a swapped kind token must not make fetch return a memory of another kind."""
    root = tmp_path / "project"
    _new_vault(root)
    database = repository_dir(root) / "context.db"
    connection = sqlite3.connect(database)
    # The second recorded memory is the "fact"; give every row its kind token.
    fact_token = connection.execute(
        "SELECT kind_token FROM memories ORDER BY rowid LIMIT 1 OFFSET 1"
    ).fetchone()[0]
    connection.execute("UPDATE memories SET kind_token = ?", (fact_token,))
    connection.commit()
    connection.close()
    result = run_cli("fetch", str(root), "--kind", "fact")
    hits = [] if result.returncode else memories_of(result)
    assert all(memory["kind"] == "fact" for memory in hits)
    if result.returncode:
        assert "search index" in result.stderr


def test_kind_and_tag_tokens_are_domain_separated(tmp_path: Path) -> None:
    """M4: the kind 'fact' and the tag 'fact' must not produce the same token."""
    root = tmp_path / "project"
    _new_vault(root)
    connection = sqlite3.connect(repository_dir(root) / "context.db")
    kind_tokens = {row[0] for row in connection.execute("SELECT kind_token FROM memories")}
    tag_tokens = {row[0] for row in connection.execute("SELECT tag_token FROM memory_tags")}
    connection.close()
    assert not kind_tokens & tag_tokens


def test_migrated_1_0_0_vault_uses_separate_subkeys(tmp_path: Path) -> None:
    """M4: after migration the master key no longer decrypts payloads or keys tokens."""
    from cryptography.fernet import Fernet, InvalidToken

    root = copy_fixture("schema-1.1", tmp_path / "project")
    assert run_cli("migrate", str(root)).returncode == 0
    storage = repository_dir(root)
    master = (storage / "context.key").read_bytes().strip()
    connection = sqlite3.connect(storage / "context.db")
    payload = connection.execute("SELECT payload FROM memories LIMIT 1").fetchone()[0]
    kind_tokens = {row[0] for row in connection.execute("SELECT kind_token FROM memories")}
    tag_tokens = {row[0] for row in connection.execute("SELECT tag_token FROM memory_tags")}
    connection.close()
    try:
        Fernet(master).decrypt(payload)
    except InvalidToken:
        pass
    else:
        raise AssertionError("the master key must not decrypt schema 2.0 payloads")
    assert not kind_tokens & tag_tokens
    assert _ids(memories_of(run_cli("fetch", str(root)))) == _ids(
        fixture_info("schema-1.1")["fetch"]["memories"]
    )
