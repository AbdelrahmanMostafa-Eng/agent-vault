"""Initialization, records, queries and schema handling (ported from test_agent_sync.py)."""

from __future__ import annotations

import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import pytest

import agent_vault.vault as vault_module
from agent_vault import db, fs, schema
from agent_vault.crypto import EncryptionError, index_token, load_key
from agent_vault.errors import RepositoryError, ValidationError
from agent_vault.locking import VaultLock
from agent_vault.storage import (
    add_memory,
    database_path,
    database_schema_version,
    ensure_initialized,
    fetch_state,
    initialize,
    key_path,
    list_memories,
    memory_count,
    repository_dir,
    repository_lock,
    upgrade_schema,
)
from agent_vault.vault import validate_project_row
from tests.conftest import insert_raw_memory, make_memory, sql, sql_value, vault_keys
from tests.helpers import IS_WINDOWS, copy_fixture, fixture_info

posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX permission bits")


def test_initialize_is_transactional_and_idempotency_safe(tmp_path: Path) -> None:
    metadata = initialize(tmp_path, "Test Project")
    assert metadata["name"] == "Test Project"
    storage = tmp_path / ".agentvault"
    assert database_path(tmp_path).exists()
    if not IS_WINDOWS:
        assert stat.S_IMODE(storage.stat().st_mode) == 0o700
        assert stat.S_IMODE(database_path(tmp_path).stat().st_mode) == 0o600
    with pytest.raises(RepositoryError, match="already initialized"):
        initialize(tmp_path)


def test_initialize_rejects_partial_and_symlink_repositories(tmp_path: Path) -> None:
    storage = tmp_path / ".agentvault"
    storage.mkdir()
    with pytest.raises(RepositoryError, match="already initialized"):
        initialize(tmp_path)
    storage.rmdir()
    if IS_WINDOWS:
        return
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "link").symlink_to(target, target_is_directory=True)
    with pytest.raises(ValidationError, match="symlink"):
        initialize(tmp_path / "link")


def test_record_and_fetch_decrypts_payload(project: Path) -> None:
    memory = make_memory()
    add_memory(project, memory)
    state = fetch_state(project)
    assert state.schema_version == "1.0"
    assert state.project["name"] == "Test Project"
    assert state.memories == (memory,)
    raw = sql_value(project, "SELECT payload FROM memories")
    assert isinstance(raw, bytes) and b"Use SQLite" not in raw
    tag_token = sql_value(project, "SELECT tag_token FROM memory_tags")
    assert isinstance(tag_token, str) and "architecture" not in tag_token


def test_memory_filters_ordering_limits_and_duplicates(project: Path) -> None:
    add_memory(
        project,
        make_memory(
            "1", kind="decision", content="one", tags=("a",), created_at="2026-01-01T00:00:00Z"
        ),
    )
    add_memory(
        project,
        make_memory(
            "2", kind="fact", content="two", tags=("b",), created_at="2026-01-02T00:00:00Z"
        ),
    )
    add_memory(
        project,
        make_memory(
            "3", kind="decision", content="three", tags=("a",), created_at="2026-01-03T00:00:00Z"
        ),
    )
    assert [item.id for item in list_memories(project, kind="decision")] == ["3", "1"]
    assert [item.id for item in list_memories(project, tag="a", limit=1)] == ["3"]
    assert [item.id for item in list_memories(project, limit=2)] == ["3", "2"]
    with pytest.raises(RepositoryError, match="greater than zero"):
        list_memories(project, limit=0)
    with pytest.raises(RepositoryError, match="identifier"):
        add_memory(project, make_memory("1"))


def test_large_unicode_and_multiline_content(project: Path) -> None:
    content = "第一行\nsecond line\n" + "✓" * 5000
    memory = make_memory("unicode", content=content, tags=("unicode",))
    add_memory(project, memory)
    assert fetch_state(project).memories[0].content == content


def test_corrupted_payload_and_key_are_safe_errors(project: Path) -> None:
    add_memory(project, make_memory("valid"))
    sql(project, "UPDATE memories SET payload = ? WHERE id = ?", (b"corrupted", "valid"))
    with pytest.raises(RepositoryError, match="corrupted"):
        fetch_state(project)
    key_path(project).unlink()
    fs.write_new_file(key_path(project), b"invalid")
    with pytest.raises(EncryptionError, match="Invalid"):
        load_key(key_path(project))


def test_upgrade_schema_from_legacy_layout(tmp_path: Path) -> None:
    # 1.0.0 built the legacy layout by stripping a fresh vault; the fixture is
    # that layout produced by the unmodified 1.0.0 code.
    root = copy_fixture("schema-1.0", tmp_path / "project")
    expected = [memory["id"] for memory in fixture_info("schema-1.0")["memories"]]
    result = upgrade_schema(root)
    assert result["status"] == "migrated" and result["from"] == "1.0"
    assert sorted(memory.id for memory in fetch_state(root).memories) == sorted(expected)
    assert upgrade_schema(root)["status"] == "already-current"
    assert Path(result["backup"]).is_file()


def test_unsupported_schema_is_rejected(project: Path) -> None:
    sql(project, "UPDATE metadata SET value = '99.0' WHERE key = 'schema_version'")
    with pytest.raises(RepositoryError, match="newer"):
        fetch_state(project)


def test_memory_count(project: Path) -> None:
    assert memory_count(project) == 0
    add_memory(project, make_memory())
    assert memory_count(project) == 1


def test_storage_detects_incomplete_and_missing_metadata(project: Path) -> None:
    key_path(project).unlink()
    with pytest.raises(RepositoryError, match="incomplete"):
        fetch_state(project)
    other = project.parent / "other"
    other.mkdir()
    initialize(other)
    sql(other, "DELETE FROM project")
    with pytest.raises(RepositoryError, match="metadata"):
        fetch_state(other)


def test_storage_rejects_corrupt_json_payload(project: Path) -> None:
    insert_raw_memory(project, "broken", {"id": "broken"})
    with pytest.raises(RepositoryError, match="corrupted"):
        fetch_state(project)


def test_database_and_key_paths_are_not_symlinks(project: Path) -> None:
    db_file = database_path(project)
    original = db_file.read_bytes()
    db_file.unlink()
    if not IS_WINDOWS:
        db_file.symlink_to(project / "elsewhere.db")
        with pytest.raises(RepositoryError):
            fetch_state(project)
        db_file.unlink()
    db_file.write_bytes(original)
    fs.harden_file(db_file)
    if not IS_WINDOWS:
        key = key_path(project)
        key.chmod(0o644)
        with pytest.raises(EncryptionError):
            fetch_state(project)
        key.chmod(0o600)
    assert fetch_state(project).memories == ()


def test_duplicate_tag_tokens_are_deduplicated(project: Path) -> None:
    add_memory(project, make_memory("dedupe", tags=("same", "same", "SAME")))
    assert sql_value(project, "SELECT COUNT(*) FROM memory_tags WHERE memory_id = 'dedupe'") == 1


def test_defensive_storage_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as context:
        context.setattr(
            db.sqlite3,
            "connect",
            lambda *a, **k: (_ for _ in ()).throw(sqlite3.DatabaseError("simulated")),
        )
        (tmp_path / "context.db").write_bytes(b"")
        with pytest.raises(RepositoryError, match="unavailable"):
            with db.connect(tmp_path / "context.db"):
                pass
    file_path = tmp_path / "file"
    file_path.write_text("x")
    with pytest.raises((FileExistsError, RepositoryError)):
        fs.make_private_dir(file_path)
    with pytest.raises(RepositoryError, match="inspect"):
        fs.harden_file(tmp_path / "missing")
    with pytest.raises(RepositoryError, match="regular file"):
        fs.harden_file(tmp_path)
    with pytest.raises(RepositoryError, match="invalid"):
        validate_project_row(
            {"project_id": "x", "name": "\x00", "root_path": "x", "created_at": "x"}
        )


def test_storage_query_error_branches(project: Path) -> None:
    # 1.0.0 injected a fake connection; the observable contract is that a
    # database that cannot be read surfaces as a safe RepositoryError.
    database_path(project).write_bytes(b"this is not a database" * 100)
    with pytest.raises(RepositoryError):
        list_memories(project)
    with pytest.raises(RepositoryError):
        fetch_state(project)
    with pytest.raises(RepositoryError):
        memory_count(project)


def test_storage_schema_version_fallback(tmp_path: Path) -> None:
    with closing(sqlite3.connect(tmp_path / "legacy.db")) as connection:
        connection.execute("CREATE TABLE memories (id TEXT)")
        assert schema.read_version(connection) == (1, 0)
        connection.execute("CREATE TABLE metadata (key TEXT, value TEXT)")
        assert schema.read_version(connection) == (1, 0)


def test_initialize_cleans_temporary_repository_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object) -> None:
        raise OSError("simulated key failure")

    monkeypatch.setattr(vault_module, "create_database", fail)
    with pytest.raises(RepositoryError, match="initialize"):
        initialize(tmp_path)
    assert not list(tmp_path.glob(".agentvault.tmp-*"))
    assert not (tmp_path / ".agentvault").exists()


def test_database_schema_version_and_project_validation(project: Path) -> None:
    # The internal schema is 2.0 since 1.1.0 (it was 1.1 in 1.0.0).
    assert database_schema_version(project) == "2.0"
    # A stored name is display text only: Agent-Vault 1.0.0 stored directory
    # names unchecked, so names with control characters must stay readable
    # (output escapes them). This test used to expect a refusal, which made
    # such 1.0.0 vaults impossible to open. A missing name is still invalid.
    sql(project, "UPDATE project SET name = ? WHERE id = 1", ("\x00bad",))
    assert fetch_state(project).project["name"] == "\x00bad"
    sql(project, "UPDATE project SET name = ? WHERE id = 1", ("  ",))
    with pytest.raises(RepositoryError, match="invalid"):
        fetch_state(project)


def test_storage_write_and_migration_error_branches(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_insert(*args: object, **kwargs: object) -> None:
        raise sqlite3.DatabaseError("simulated")

    with monkeypatch.context() as context:
        import agent_vault.storage as storage_module

        context.setattr(storage_module, "insert_memory", failing_insert)
        with pytest.raises(RepositoryError, match="write"):
            add_memory(project, make_memory("write-error"))
    assert memory_count(project) == 0
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    sql(legacy, "UPDATE memories SET payload = ? WHERE id = 'fixture-0001'", (b"broken",))
    before = database_path(legacy).read_bytes()
    with pytest.raises(RepositoryError, match="migration"):
        upgrade_schema(legacy)
    assert database_path(legacy).read_bytes() == before


def test_storage_newer_schema_is_rejected() -> None:
    with pytest.raises(RepositoryError, match="newer"):
        schema.check_supported((9, 0))
    with pytest.raises(RepositoryError, match="newer"):
        schema.check_supported((2, 1))


def test_version_comparison_is_numeric() -> None:
    """1.0.0 compared versions as strings, so "10.0" < "9.0" and "1.10" > "1.9" went wrong."""
    assert schema.parse_version("10.0") > schema.parse_version("9.0")
    assert schema.parse_version("1.10") > schema.parse_version("1.9")
    with pytest.raises(RepositoryError, match="newer"):
        schema.check_supported(schema.parse_version("10.0"))
    for bad in ("2", "2.0.1", "two", "", None, "2.0 "):
        with pytest.raises(RepositoryError, match="Unsupported"):
            schema.parse_version(bad)


def test_indexed_filters_and_offset_pagination(project: Path) -> None:
    add_memory(project, make_memory("a", kind="decision", tags=("shared",)))
    add_memory(project, make_memory("b", kind="fact", tags=("shared",)))
    add_memory(project, make_memory("c", kind="decision", tags=("other",)))
    page = list_memories(project, kind="decision", limit=1, offset=1)
    assert [memory.id for memory in page] == ["a"]
    with pytest.raises(RepositoryError, match="offset"):
        list_memories(project, offset=-1)
    keys = vault_keys(project)
    kind_token = index_token(keys.index_key, "kind", "decision")
    tag_token = index_token(keys.index_key, "tag", "shared")
    with closing(sqlite3.connect(database_path(project))) as connection:
        kind_plan = " ".join(
            str(row[3])
            for row in connection.execute(
                "EXPLAIN QUERY PLAN SELECT id FROM memories WHERE kind_token = ?", (kind_token,)
            )
        )
        tag_plan = " ".join(
            str(row[3])
            for row in connection.execute(
                "EXPLAIN QUERY PLAN SELECT memory_id FROM memory_tags WHERE tag_token = ?",
                (tag_token,),
            )
        )
    assert "memories_kind_token_idx" in kind_plan
    assert "memory_tags_tag_token_idx" in tag_plan


def test_repository_lock_rejects_uninitialized_path(tmp_path: Path) -> None:
    with pytest.raises(RepositoryError, match="not initialized"):
        with repository_lock(tmp_path):
            pass


def test_storage_durability_and_schema_failure_branches(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not IS_WINDOWS:
        with monkeypatch.context() as context:
            context.setattr(fs.os, "open", lambda *a, **k: (_ for _ in ()).throw(OSError("denied")))
            with pytest.raises(RepositoryError, match="durably"):
                fs.fsync_dir(tmp_path)
    file_path = tmp_path / "file"
    file_path.write_text("x")
    with pytest.raises((FileExistsError, RepositoryError)):
        fs.make_private_dir(file_path)
    with pytest.raises(RepositoryError, match="Unsupported"):
        schema.check_supported((0, 9))
    with pytest.raises(RepositoryError, match="kind"):
        list_memories(project, kind="bad")


def test_storage_metadata_and_read_failure_branches(project: Path) -> None:
    with pytest.raises(RepositoryError, match="invalid"):
        validate_project_row(
            {
                "project_id": "",
                "name": "Project",
                "root_path": str(project),
                "created_at": "2026-01-01T00:00:00Z",
            }
        )
    with pytest.raises(RepositoryError, match="tag"):
        list_memories(project, tag="\x00bad")
    database_path(project).write_bytes(b"\x00" * 4096)
    with pytest.raises(RepositoryError):
        list_memories(project)


def test_ensure_initialized_reports_invalid_persisted_metadata(project: Path) -> None:
    sql(project, "UPDATE project SET name = '' WHERE id = 1")
    with pytest.raises(RepositoryError, match="Project metadata is invalid"):
        ensure_initialized(project)


def test_vault_lock_survives_replacement_of_the_lock_file(project: Path) -> None:
    """A lock taken on a lock file that was replaced must not be trusted."""
    storage = project / ".agentvault"
    lock = VaultLock(storage, exclusive=True, timeout=1)
    real_is_current = lock._is_current
    calls = {"n": 0}

    def replaced_once(fd: int) -> bool:
        calls["n"] += 1
        return calls["n"] > 1 and real_is_current(fd)

    lock._is_current = replaced_once  # type: ignore[method-assign]
    with lock:
        assert lock.held
    assert calls["n"] == 2


def test_connections_are_always_closed(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """M1: every connection opened for a command is closed when the command ends."""
    opened: list[sqlite3.Connection] = []
    real_connect = db.sqlite3.connect

    def tracking(*args: object, **kwargs: object) -> sqlite3.Connection:
        connection = real_connect(*args, **kwargs)  # type: ignore[arg-type]
        opened.append(connection)
        return connection

    monkeypatch.setattr(db.sqlite3, "connect", tracking)
    add_memory(project, make_memory())
    fetch_state(project, kind="decision")
    memory_count(project)
    assert opened
    for connection in opened:
        with pytest.raises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")


def test_fetch_reports_the_actual_project_path(tmp_path: Path) -> None:
    """M5: the envelope's root_path is where the project is, even after it moved."""
    original = tmp_path / "original"
    original.mkdir()
    initialize(original)
    moved = tmp_path / "moved"
    original.rename(moved)
    assert fetch_state(moved).project["root_path"] == str(moved.resolve())
    add_memory(moved, make_memory())
    assert sql_value(moved, "SELECT root_path FROM project") == str(moved.resolve())


@pytest.mark.parametrize("legacy", [False, True])
def test_memories_are_ordered_by_instant_not_by_spelling(tmp_path: Path, legacy: bool) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "legacy") if legacy else tmp_path / "new"
    if not legacy:
        root.mkdir()
        initialize(root)
    else:
        for row_id in (
            "fixture-0001",
            "fixture-0002",
            "fixture-0003",
            "fixture-0004",
            "fixture-0005",
        ):
            sql(root, "DELETE FROM memory_tags WHERE memory_id = ?", (row_id,))
            sql(root, "DELETE FROM memories WHERE id = ?", (row_id,))
    earlier = make_memory("earlier", created_at="2026-01-01T10:00:00+02:00")  # 08:00Z
    later = make_memory("later", created_at="2026-01-01T09:00:00Z")
    if legacy:
        from agent_vault.crypto import encrypt

        master = load_key(key_path(root))
        for memory in (earlier, later):
            payload = encrypt(master, __import__("json").dumps(memory.to_dict()))
            sql(
                root,
                "INSERT INTO memories (id, created_at, kind_token, payload) VALUES (?, ?, 'x', ?)",
                (memory.id, memory.created_at, payload),
            )
    else:
        add_memory(root, earlier)
        add_memory(root, later)
    assert [memory.id for memory in fetch_state(root).memories] == ["later", "earlier"]


def test_migration_rebuilds_every_table_whatever_the_1_x_layout(tmp_path: Path) -> None:
    """An optional 1.x table with an extra column must not survive into schema 2.0."""
    from tests.helpers import copy_fixture, run_cli

    root = copy_fixture("schema-1.1", tmp_path / "project")
    sql(root, "ALTER TABLE metadata ADD COLUMN extra TEXT")
    result = run_cli("migrate", str(root))
    assert result.returncode == 0, result.stderr
    assert run_cli("verify", str(root)).returncode == 0
    assert run_cli("fetch", str(root)).returncode == 0


def test_migration_checks_the_new_layout_before_it_commits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_vault import schema
    from agent_vault.crypto import load_key
    from agent_vault.vault import migrate_database
    from tests.helpers import copy_fixture

    root = copy_fixture("schema-1.1", tmp_path / "project")
    real_check = schema.check_shape

    def refuse_new_layout(connection: sqlite3.Connection, version: schema.Version) -> None:
        if version == schema.CURRENT_VERSION:
            raise RepositoryError("layout refused")
        real_check(connection, version)

    monkeypatch.setattr(schema, "check_shape", refuse_new_layout)
    database = root / ".agentvault" / "context.db"
    with pytest.raises(RepositoryError, match="layout refused"):
        migrate_database(database, load_key(root / ".agentvault" / "context.key"))
    assert sql_value(root, "SELECT value FROM metadata WHERE key = 'schema_version'") == "1.1"


def test_reading_works_on_a_read_only_file_system(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared lock needs only read access; no writer can run on a read-only file system."""
    import errno

    import agent_vault.locking as locking

    real_open = os.open

    def read_only_open(path: object, flags: int, *args: object) -> int:
        if flags & (os.O_RDWR | os.O_WRONLY | os.O_CREAT):
            raise OSError(errno.EROFS, "Read-only file system")
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(locking.os, "open", read_only_open)
    state = fetch_state(project)
    assert state.project["root_path"] == str(project)
    with pytest.raises(RepositoryError, match="read-only"):
        with locking.VaultLock(project / ".agentvault", exclusive=True):
            pass


@pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="needs POSIX permissions enforced (not root)",
)
def test_reading_works_when_the_vault_is_not_writable(project: Path) -> None:
    from tests.helpers import run_cli

    storage = project / ".agentvault"
    files = [path for path in storage.iterdir() if path.is_file()]
    for path in files:
        path.chmod(0o400)
    storage.chmod(0o500)
    try:
        for args in (("fetch", str(project)), ("status", str(project)), ("verify", str(project))):
            result = run_cli(*args)
            assert result.returncode == 0, (args, result.stderr)
    finally:
        storage.chmod(0o700)
        for path in files:
            path.chmod(0o600)


def test_a_read_only_vault_without_a_lock_file_is_refused_clearly(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Agent-Vault 1.0.0's oldest vaults have no lock file; on a read-only mount none can be made.

    Reading without the lock was allowed for a while, on the theory that a
    read-only file system has no writers; a read-only bind mount of a vault
    that is writable elsewhere disproves that. The refusal says what to do.
    """
    import errno

    import agent_vault.locking as locking

    (project / ".agentvault" / ".operation.lock").unlink()
    real_open = os.open

    def read_only_open(path: object, flags: int, *args: object) -> int:
        if flags & (os.O_RDWR | os.O_WRONLY | os.O_CREAT):
            raise OSError(errno.EROFS, "Read-only file system")
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(locking.os, "open", read_only_open)
    with pytest.raises(RepositoryError, match="no lock file.*read-only"):
        fetch_state(project)

    def no_permission(path: object, flags: int, *args: object) -> int:
        if flags & os.O_CREAT:
            raise OSError(errno.EACCES, "Permission denied")
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(locking.os, "open", no_permission)
    with pytest.raises(RepositoryError, match="no lock file.*permission denied"):
        fetch_state(project)


def test_a_1_0_0_vault_on_read_only_storage_gets_an_accurate_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLite cannot open a write-ahead-log database read-only; that is not corruption."""
    import agent_vault.db as db_module
    from tests.helpers import copy_fixture

    root = copy_fixture("schema-1.0", tmp_path / "project")
    real_connect = db_module.sqlite3.connect

    def unable(*args: object, **kwargs: object) -> sqlite3.Connection:
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(db_module.sqlite3, "connect", unable)
    monkeypatch.setattr(db_module.os, "access", lambda path, mode: False)
    with pytest.raises(RepositoryError, match="read-only for you.*open it once where it is"):
        fetch_state(root)
    monkeypatch.setattr(db_module.os, "access", lambda path, mode: True)
    with pytest.raises(RepositoryError, match="unavailable or corrupted"):
        fetch_state(root)
    monkeypatch.setattr(db_module.sqlite3, "connect", real_connect)


def _journal_bytes(root: Path) -> tuple[int, int]:
    """The database header's write and read format versions: 1 for a rollback journal, 2 for WAL."""
    header = database_path(root).read_bytes()[:20]
    return header[18], header[19]


def _switch_to_wal(root: Path) -> None:
    """What every Agent-Vault 1.0.0 command does first."""
    with closing(sqlite3.connect(database_path(root))) as connection:
        assert connection.execute("PRAGMA journal_mode = WAL").fetchone()[0] == "wal"
    assert _journal_bytes(root) == (2, 2)


@pytest.mark.parametrize("kind", ["1.0.0 format", "opened by 1.0.0"])
def test_the_command_the_read_only_message_names_makes_the_vault_readable_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Review 10 H1: the message promised that "the first write" fixes such a vault.

    `forget` is a write that does not upgrade a 1.0.0-format vault, so the
    vault stayed in WAL mode. The message must name a command, and that
    command must switch both kinds of vault to a rollback journal.
    """
    import re

    import agent_vault.db as db_module
    from tests.helpers import copy_fixture, run_cli

    root = copy_fixture("schema-1.0", tmp_path / "project")
    if kind == "opened by 1.0.0":
        assert run_cli("migrate", str(root)).returncode == 0
        _switch_to_wal(root)
    assert _journal_bytes(root) == (2, 2)

    def unable(*args: object, **kwargs: object) -> sqlite3.Connection:
        raise sqlite3.OperationalError("unable to open database file")

    with monkeypatch.context() as patch:
        patch.setattr(db_module.sqlite3, "connect", unable)
        patch.setattr(db_module.os, "access", lambda path, mode: False)
        with pytest.raises(RepositoryError) as refused:
            fetch_state(root)
    named = re.findall(r"`agent-vault ([a-z-]+)`", str(refused.value))
    assert named, str(refused.value)
    for command in named:
        result = run_cli(command, str(root))
        assert result.returncode == 0, result.stdout + result.stderr
    assert _journal_bytes(root) == (1, 1)
    assert run_cli("verify", str(root)).returncode == 0


def test_forget_does_not_upgrade_a_1_0_0_vault(tmp_path: Path) -> None:
    """Review 10 H1: the documents say so; `forget` must work where the upgrade refuses."""
    import json

    from tests.helpers import copy_fixture, run_cli

    root = copy_fixture("schema-1.0", tmp_path / "project")
    listed = json.loads(run_cli("fetch", str(root)).stdout)["memories"]
    result = run_cli("forget", "--path", str(root), listed[0]["id"])
    assert result.returncode == 0, result.stdout + result.stderr
    status = json.loads(run_cli("status", str(root)).stdout)
    assert status["migration_needed"] is True
    assert _journal_bytes(root) == (2, 2)


@pytest.mark.parametrize("command", ["record", "repair", "rotate-key", "forget", "migrate"])
def test_a_vault_that_1_0_0_switched_to_wal_gets_its_rollback_journal_back(
    project: Path, command: str
) -> None:
    """Review 9 G2: every 1.0.0 command sets WAL mode before it refuses a 2.0 vault.

    A WAL database cannot be read from read-only storage; the next command
    that takes the exclusive lock must switch it back.
    """
    from agent_vault.lifecycle import forget, migrate, rotate_key, verify

    _switch_to_wal(project)

    if command == "record":
        add_memory(project, make_memory())
    elif command == "repair":
        verify(project, repair=True)
    elif command == "forget":
        forget(project, add_memory(project, make_memory()).id)
        _switch_to_wal(project)
        forget(project, add_memory(project, make_memory()).id)
    elif command == "migrate":
        assert migrate(project)["status"] == "already-current"
    else:
        rotate_key(project)
    assert _journal_bytes(project) == (1, 1)
    assert sorted(path.name for path in repository_dir(project).iterdir() if "-" in path.name) == []
    assert verify(project)["status"] == "ok"


def test_a_network_path_becomes_a_uri_sqlite_accepts() -> None:
    """Review 9 G1: `\\\\server\\share\\...` gave `file://server/share/...`.

    SQLite refuses a URI with a host unless it was built with
    SQLITE_ALLOW_URI_AUTHORITY, which Python's Windows build is not, so every
    command failed on a vault or backup destination on a network share. The
    host belongs in the path, after an empty authority.
    """
    from pathlib import PureWindowsPath

    uri = db._uri(PureWindowsPath(r"\\nas\backups\project\.agentvault\context.db"), "rw")
    assert uri == "file:////nas/backups/project/.agentvault/context.db?mode=rw"
    assert db._uri(PureWindowsPath(r"C:\a b\%x#\context.db"), "ro") == (
        "file:///C:/a%20b/%25x%23/context.db?mode=ro"
    )
    with pytest.raises(sqlite3.OperationalError) as refused:
        sqlite3.connect(uri, uri=True).close()
    assert "authority" not in str(refused.value)


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows network paths")
def test_a_vault_and_a_backup_on_a_network_path_work(tmp_path: Path) -> None:
    """Review 9 G1, for real: the temporary folder reached through `\\\\localhost\\C$\\...`."""
    import json

    from tests.helpers import run_cli

    unc = Path(rf"\\localhost\{tmp_path.drive[0]}$" + str(tmp_path)[len(tmp_path.drive) :])
    if not unc.is_dir():
        pytest.skip("the administrative share is not reachable here")
    project = unc / "project"
    project.mkdir()
    assert run_cli("init", str(project)).returncode == 0
    recorded = run_cli("record", "kept on a share", "--path", str(project))
    assert recorded.returncode == 0, recorded.stderr
    archive = unc / "out" / "vault.zip"
    backed_up = run_cli("backup", str(archive), "--path", str(project))
    assert backed_up.returncode == 0, backed_up.stderr
    restored = run_cli("restore", str(archive), "--path", str(unc / "restored"))
    assert restored.returncode == 0, restored.stderr
    fetched = run_cli("fetch", str(unc / "restored"))
    assert fetched.returncode == 0, fetched.stderr
    assert [m["content"] for m in json.loads(fetched.stdout)["memories"]] == ["kept on a share"]
    verified = run_cli("verify", str(project))
    assert verified.returncode == 0, verified.stderr
