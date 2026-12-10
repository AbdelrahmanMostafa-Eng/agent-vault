"""The vault state machine: layout, sessions, key resolution, recovery and migration.

On-disk states
--------------
A vault is ``<root>/.diarist/`` containing ``context.db`` (SQLite, schema
2.0), ``context.key`` (the master secret), ``.operation.lock`` and a
``.gitignore`` that makes Git ignore the whole directory. The directory itself
is created once, by an atomic rename, and is never replaced afterwards.

The database records the fingerprint (``key_id``) of the key it needs. Every
operation that changes which key the database needs (``rotate-key``,
``restore``) follows the same protocol:

1. write the new key durably to ``context.key.pending``;
2. switch the database in **one atomic step** (a single SQLite commit for
   rotation, a single ``os.replace`` of the database file for restore);
3. rename ``context.key.pending`` over ``context.key``.

Before step 2 the database still names the old key, which is still in
``context.key``; the pending file is an orphan that recovery deletes. After
step 2 the database names the new key, which is in ``context.key.pending``
until step 3 finishes. Readers resolve the key by fingerprint, so both states
are complete and readable; writers finish step 3 under the exclusive lock.
Recovery never guesses: if no key file matches the database, it stops and
keeps every file.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import db, fs, schema
from .crypto import (
    KeyMaterial,
    decrypt,
    decrypt_payload,
    derive_keys,
    encrypt_payload,
    generate_key,
    index_token,
    key_fingerprint,
    load_key,
    normalize_token_value,
)
from .errors import (
    DiaristError,
    EncryptionError,
    RecoveryRequiredError,
    RepositoryError,
    ValidationError,
    VaultBusyError,
)
from .locking import LOCK_FILENAME, VaultLock
from .models import Memory, utc_now
from .output import shell_command
from .validation import (
    canonical_sort_key,
    default_project_name,
    normalize_root,
    stored_project_name,
    validate_memory_dict,
    validate_project_name,
    validate_timestamp,
)

PUBLIC_SCHEMA_VERSION = "1.0"
STORAGE_DIRNAME = ".diarist"
OLD_STORAGE_DIRNAME = ".agentvault"
DATABASE_FILENAME = "context.db"
KEY_FILENAME = "context.key"
PENDING_KEY_FILENAME = "context.key.pending"
BACKUPS_DIRNAME = "backups"
STAGING_PREFIX = ".staging-"
ROOT_TEMP_PREFIX = ".diarist.tmp-"
LEGACY_ROTATION_PREFIX = ".rotation-"
LEGACY_PREVIOUS_PREFIX = ".agentvault.previous-"
LEGACY_RESTORE_PREFIX = ".agentvault.restore-"
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")

_TEMP_FILE = re.compile(r"\..+\.[0-9a-f]{16}\.tmp")

# Things the person running a command should be told that are not part of its
# JSON result (for example that a write upgraded the vault's format). The CLI
# prints and clears them after each command.
NOTICES: list[str] = []
_KEY_ID = re.compile(r"[0-9a-f]{32}")
_DISPLAY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def display_id(value: object) -> str:
    """Return a memory id that is safe to print, or a placeholder."""
    return value if isinstance(value, str) and _DISPLAY_ID.fullmatch(value) else "<invalid id>"


@dataclass(frozen=True)
class VaultPaths:
    """Well-known paths of one vault."""

    root: Path
    dirname: str = STORAGE_DIRNAME

    @property
    def storage(self) -> Path:
        return self.root / self.dirname

    @property
    def db(self) -> Path:
        return self.storage / DATABASE_FILENAME

    @property
    def key(self) -> Path:
        return self.storage / KEY_FILENAME

    @property
    def pending_key(self) -> Path:
        return self.storage / PENDING_KEY_FILENAME

    @property
    def backups(self) -> Path:
        return self.storage / BACKUPS_DIRNAME

    @property
    def lock(self) -> Path:
        return self.storage / LOCK_FILENAME


def select_paths(root: Path) -> VaultPaths:
    """Pin the vault name before opening files or creating a directory."""
    if os.path.lexists(root / OLD_STORAGE_DIRNAME):
        if not os.path.lexists(root / STORAGE_DIRNAME):
            return VaultPaths(root, OLD_STORAGE_DIRNAME)
        # A concurrent atomic rename can appear in both successive observations.
        if os.path.lexists(root / OLD_STORAGE_DIRNAME):
            raise RepositoryError(
                "Both .agentvault and .diarist exist. Keep both. Move each complete "
                "folder to a separate project directory, then run 'diarist verify' "
                "in each project before choosing which vault to use."
            )
    return VaultPaths(root)


def vault_paths(root: Path, *, must_exist: bool = True) -> VaultPaths:
    return select_paths(normalize_root(root, must_exist=must_exist))


def legacy_rotation_dirs(paths: VaultPaths) -> list[Path]:
    if not paths.storage.is_dir():
        return []
    return sorted(paths.storage.glob(f"{LEGACY_ROTATION_PREFIX}*"))


def move_aside_legacy_rotations(paths: VaultPaths, label: str) -> Path | None:
    """Move 1.0.0 ``.rotation-*`` leftovers into ``backups/`` (exclusive lock held).

    Used when the leftovers belong to a vault that is being replaced, or that
    has since been upgraded, so they must never be resolved against the live
    database. They are kept, not deleted: they may hold the only copy of
    something.
    """
    return _move_into_backups(paths, legacy_rotation_dirs(paths), f"{label}-1.0.0-rotation")


def move_aside_legacy_restore_leftovers(paths: VaultPaths) -> Path | None:
    """Move 1.0.0 ``.agentvault.previous-*``/``.agentvault.restore-*`` into ``backups/``.

    Only for leftovers next to an existing vault (exclusive lock held): 1.0.0
    was killed after installing the new vault and before deleting the old one.
    They hold an older key and database, so they are kept inside the vault,
    where Git ignores them, rather than deleted.
    """
    return _move_into_backups(paths, legacy_restore_leftovers(paths.root), "1.0.0-restore")


def _move_into_backups(paths: VaultPaths, directories: list[Path], label: str) -> Path | None:
    if not directories:
        return None
    for directory in directories:
        fs.reject_link(directory, "Agent-Vault 1.0.0 leftover directory")
    fs.make_private_dir(paths.backups, exist_ok=True)
    stamp = utc_now().replace("-", "").replace(":", "")
    target = paths.backups / f"{label}-{stamp}-{uuid.uuid4().hex[:8]}"
    fs.make_private_dir(target)
    parents = {directory.parent for directory in directories}
    for directory in directories:
        os.replace(directory, target / directory.name)
    fs.fsync_dir(target)
    for parent in parents:
        fs.fsync_dir(parent)
    fs.durable_step("legacy.leftovers-moved-aside")
    return target


def ignore_legacy_restore_leftovers(root: Path) -> None:
    """Make 1.0.0 restore leftovers ignore themselves in Git (they hold a key)."""
    for leftover in legacy_restore_leftovers(root):
        fs.ensure_self_ignoring(leftover)


def legacy_restore_leftovers(root: Path) -> list[Path]:
    """Directories a killed 1.0.0 ``restore --force`` leaves next to the vault."""
    found = [*root.glob(f"{LEGACY_PREVIOUS_PREFIX}*"), *root.glob(f"{LEGACY_RESTORE_PREFIX}*")]
    return sorted(path for path in found if path.is_dir() and not fs.is_link(path))


def root_temp_dirs(root: Path) -> list[Path]:
    return sorted(path for path in root.glob(f"{ROOT_TEMP_PREFIX}*") if path.is_dir())


def automatic_backups(paths: VaultPaths) -> list[Path]:
    """Everything Diarist saved in ``backups/``: archives and copied directories.

    Each holds a key and a database (a directory when the replaced vault could
    not be verified, or for moved 1.0.0 leftovers). Hidden temporary files of
    an unfinished backup are excluded; the next writer removes them.
    """
    if not paths.backups.is_dir():
        return []
    return sorted(
        path
        for path in paths.backups.iterdir()
        if not path.name.startswith(".") and not fs.is_link(path)
    )


# --- Sessions ---------------------------------------------------------------------


@dataclass
class Session:
    """An open vault: a configured connection plus the resolved key, under the lock."""

    paths: VaultPaths
    connection: sqlite3.Connection
    version: schema.Version
    exclusive: bool
    master: bytes
    key_source: Path
    keys: KeyMaterial | None
    project: dict[str, str]

    @property
    def legacy(self) -> bool:
        return self.version != schema.CURRENT_VERSION

    @property
    def current_keys(self) -> KeyMaterial:
        if self.keys is None:
            raise RepositoryError("This operation requires a migrated (schema 2.0) vault")
        return self.keys

    def decode(self, row: sqlite3.Row) -> Memory:
        """Decrypt and validate one row, and check that it belongs to its row id."""
        return decode_row(row, master=self.master, keys=self.keys)


def decode_row(row: sqlite3.Row, *, master: bytes, keys: KeyMaterial | None) -> Memory:
    row_id = row["id"]
    payload = row["payload"]
    try:
        if not isinstance(payload, bytes):
            raise ValidationError("payload is not a blob")
        plaintext = (
            decrypt(master, payload) if keys is None else decrypt_payload(keys.payload, payload)
        )
        memory = validate_memory_dict(json.loads(plaintext), stored=True)
    except (EncryptionError, ValidationError, ValueError, TypeError, RecursionError) as exc:
        raise RepositoryError(f"Memory {display_id(row_id)} is corrupted or invalid") from exc
    if memory.id != row_id:
        raise RepositoryError(
            f"Memory {display_id(row_id)} does not match the identifier sealed in its encrypted "
            "payload; the row was changed outside Diarist"
        )
    return memory


def read_project(connection: sqlite3.Connection) -> dict[str, str]:
    try:
        row = connection.execute(
            "SELECT project_id, name, root_path, created_at FROM project WHERE id = 1"
        ).fetchone()
    except sqlite3.DatabaseError as exc:
        raise RepositoryError("Project metadata is missing from the Diarist database") from exc
    return validate_project_row(row)


def validate_project_row(row: object) -> dict[str, str]:
    if row is None:
        raise RepositoryError("Project metadata is missing from the Diarist database")
    try:
        project = {
            "project_id": row["project_id"],  # type: ignore[index]
            "name": row["name"],  # type: ignore[index]
            "root_path": row["root_path"],  # type: ignore[index]
            "created_at": row["created_at"],  # type: ignore[index]
        }
    except (KeyError, TypeError, IndexError) as exc:
        raise RepositoryError("Project metadata is missing required fields") from exc
    try:
        stored_project_name(project["name"])
        validate_timestamp(project["created_at"], "project created_at", stored=True)
    except ValidationError as exc:
        raise RepositoryError("Project metadata is invalid") from exc
    if not isinstance(project["project_id"], str) or not project["project_id"].strip():
        raise RepositoryError("Project metadata is invalid")
    if not isinstance(project["root_path"], str):
        raise RepositoryError("Project metadata is invalid")
    return project


def stored_key_id(connection: sqlite3.Connection) -> str:
    row = connection.execute("SELECT value FROM metadata WHERE key = 'key_id'").fetchone()
    if row is None or not isinstance(row[0], str) or not _KEY_ID.fullmatch(row[0]):
        raise RepositoryError("Diarist database does not record a valid key fingerprint")
    return str(row[0])


def resolve_key(paths: VaultPaths, wanted: str) -> tuple[bytes, Path]:
    """Return the master secret whose fingerprint the database names."""
    present = False
    for candidate in (paths.key, paths.pending_key):
        if not os.path.lexists(candidate):
            continue
        present = True
        master = load_key(candidate)
        if key_fingerprint(master) == wanted:
            return master, candidate
    if not present:
        raise RepositoryError("Diarist repository is incomplete; restore or reinitialize it")
    raise RepositoryError(
        "The encryption key does not belong to this database (fingerprint mismatch). "
        "Restore the matching key or a verified backup; no files were changed."
    )


def _check_storage(paths: VaultPaths) -> None:
    storage = paths.storage
    if fs.is_link(storage) or (storage.exists() and not storage.is_dir()):
        raise RepositoryError("Diarist storage path is not a safe directory")
    if storage.exists():
        return
    leftovers = legacy_restore_leftovers(paths.root)
    if leftovers:
        try:
            ignore_legacy_restore_leftovers(paths.root)  # they hold a key
        except (DiaristError, OSError):
            pass  # best effort; the repair below makes them ignored too
        names = ", ".join(path.name for path in leftovers)
        repair = shell_command("diarist", "verify", "--repair", str(paths.root))
        raise RecoveryRequiredError(
            f"Diarist found an interrupted restore from Agent-Vault 1.0.0 ({names}); the "
            f"vault data is kept there. Run {repair} to put the last complete vault back."
        )
    raise RepositoryError(f"Diarist is not initialized at {paths.root}. Run 'diarist init' first.")


@contextmanager
def _session(paths: VaultPaths, *, exclusive: bool) -> Iterator[Session]:
    if fs.is_link(paths.db):
        raise RepositoryError("Diarist database must not be a symlink")
    has_key = os.path.lexists(paths.key) or os.path.lexists(paths.pending_key)
    if not paths.db.is_file() or not has_key:
        raise RepositoryError("Diarist repository is incomplete; restore or reinitialize it")
    with db.connect(paths.db, read_only=not exclusive) as connection:
        version = schema.check_supported(schema.read_version(connection))
        schema.check_shape(connection, version)
        project = read_project(connection)
        if version == schema.CURRENT_VERSION:
            master, source = resolve_key(paths, stored_key_id(connection))
            keys: KeyMaterial | None = derive_keys(master)
        else:
            master, source, keys = load_key(paths.key), paths.key, None
        yield Session(paths, connection, version, exclusive, master, source, keys, project)


# --- Recovery (exclusive lock held) -----------------------------------------------


def _remove_orphans(paths: VaultPaths) -> None:
    """Delete temporary files and staging directories that no state references.

    That includes what a killed automatic backup left in ``backups/``: a
    temporary archive holds the key, so it must not linger.
    """
    changed = False
    for entry in paths.storage.iterdir():
        if entry.name.startswith(STAGING_PREFIX) and entry.is_dir():
            fs.remove_tree(entry)
            changed = True
        elif _TEMP_FILE.fullmatch(entry.name) and entry.is_file() and not fs.is_link(entry):
            entry.unlink()
            changed = True
    if changed:
        fs.fsync_dir(paths.storage)
    if paths.backups.is_dir() and not fs.is_link(paths.backups):
        removed = False
        for entry in paths.backups.iterdir():
            if not _TEMP_FILE.fullmatch(entry.name) or fs.is_link(entry):
                continue
            if entry.is_dir():
                fs.remove_tree(entry)
            else:
                entry.unlink()
            removed = True
        if removed:
            fs.fsync_dir(paths.backups)


def finalize_pending_key(paths: VaultPaths) -> None:
    """Finish or discard a key switch (step 3 of the protocol)."""
    if not os.path.lexists(paths.pending_key) or not paths.db.is_file():
        return
    fs.reject_link(paths.pending_key, "pending encryption key")
    with db.connect(paths.db) as connection:
        version = schema.check_supported(schema.read_version(connection))
        wanted = stored_key_id(connection) if version == schema.CURRENT_VERSION else None
    live_matches = False
    if wanted is not None and os.path.lexists(paths.key):
        try:
            live_matches = key_fingerprint(load_key(paths.key)) == wanted
        except EncryptionError as exc:
            if "too broad" in str(exc):
                raise
    if wanted is None or live_matches:
        paths.pending_key.unlink()
        fs.fsync_dir(paths.storage)
        fs.durable_step("recover.orphan-pending-key-removed")
        return
    if key_fingerprint(load_key(paths.pending_key)) == wanted:
        fs.replace_durably(paths.pending_key, paths.key)
        fs.durable_step("recover.pending-key-installed")


def recover(paths: VaultPaths) -> None:
    """Bring the vault to a single complete state. Requires the exclusive lock."""
    if legacy_rotation_dirs(paths):
        from .legacy import recover_rotation

        recover_rotation(paths)
    _remove_orphans(paths)
    finalize_pending_key(paths)
    _keep_rollback_journal(paths)


def protect_storage(paths: VaultPaths, *, include_key: bool = False) -> bool:
    """Re-apply Git exclusion and owner-only permissions (exclusive lock held).

    The key file is only checked, not changed, unless ``include_key`` is set
    (``verify --repair``): a key that was readable by others may already have
    been read, and the person should hear about it rather than have it fixed
    silently. Returns whether the key's permissions were tightened.
    """
    fs.ensure_self_ignoring(paths.storage)
    ignore_legacy_restore_leftovers(paths.root)
    fs.harden_dir(paths.storage)
    for path in (paths.db, paths.lock):
        if path.is_file() and not fs.is_link(path):
            fs.harden_file(path)
    tightened = False
    for key in (paths.key, paths.pending_key):
        if include_key and key.is_file() and not fs.is_link(key) and fs.permission_problem(key):
            fs.harden_file(key)
            tightened = True
    return tightened


def _protect_best_effort(paths: VaultPaths) -> None:
    try:
        fs.ensure_self_ignoring(paths.storage)
        ignore_legacy_restore_leftovers(paths.root)
    except (DiaristError, OSError):
        pass  # A read-only file system must not stop a read; status reports it.


def _keep_rollback_journal(paths: VaultPaths) -> None:
    """Undo the write-ahead log that an Agent-Vault 1.0.0 client switched on (exclusive lock held).

    Every 1.0.0 command switches the database to WAL mode before it reads the
    schema version and refuses a 2.0 vault. A WAL database cannot be read
    from read-only storage, so a writer switches a 2.0 database back. A 1.x
    database keeps WAL mode until it is migrated, which switches it.
    """
    if not paths.db.is_file():
        return
    with db.connect(paths.db) as connection:
        if schema.read_version(connection) == schema.CURRENT_VERSION:
            db.set_rollback_journal(connection)


@contextmanager
def open_vault(root: Path | VaultPaths, *, write: bool, migrate: bool = True) -> Iterator[Session]:
    """Open a vault under the lock: shared for readers, exclusive for writers.

    Readers never change memories or the format (their connection is
    ``query_only``; SQLite may still roll back a hot journal or checkpoint a
    WAL file, which changes bytes, not content). If a reader finds a state that needs
    recovery, it releases its lock, recovers under the exclusive lock, and then
    takes a fresh shared lock and re-reads the state.
    """
    paths = root if isinstance(root, VaultPaths) else vault_paths(root)
    _check_storage(paths)
    if not write and legacy_rotation_dirs(paths):
        with VaultLock(paths.storage, exclusive=True):
            recover(paths)
    with VaultLock(paths.storage, exclusive=write):
        if write:
            protect_storage(paths)
            recover(paths)
            if migrate:
                result = migrate_locked(paths)
                if result["status"] == "migrated":
                    NOTICES.append(
                        f"upgraded this vault from the 1.0.0 format (schema {result['from']}) to "
                        f"schema 2.0; Agent-Vault 1.0.0 can no longer open it. A verified backup "
                        f"of the old format is at {result['backup']}"
                    )
        else:
            _protect_best_effort(paths)
            if legacy_rotation_dirs(paths):
                raise VaultBusyError("The vault changed while it was being opened; try again")
        with _session(paths, exclusive=write) as session:
            yield session


# --- Creating and migrating databases ---------------------------------------------


def _statements(ddl: str) -> list[str]:
    return [statement.strip() for statement in ddl.split(";") if statement.strip()]


# 1.x tables are renamed to these while their rows are copied into the
# canonical schema 2.0 tables, then dropped, all in one transaction.
_LEGACY_STAGING = {
    "memories": "legacy_memories",
    "project": "legacy_project",
    "schema_migrations": "legacy_schema_migrations",
}
_LEGACY_DROPPED = ("memory_tags", "metadata")
_LEGACY_INDEXES = (
    "memories_created_at_idx",
    "memories_kind_token_idx",
    "memory_tags_tag_token_idx",
)


def encode_payload(keys: KeyMaterial, memory: Memory) -> bytes:
    payload = json.dumps(memory.to_dict(), separators=(",", ":"), sort_keys=True)
    return encrypt_payload(keys.payload, payload)


def tag_tokens(keys: KeyMaterial, memory: Memory) -> list[str]:
    return sorted({index_token(keys.index_key, "tag", tag) for tag in memory.tags})


def insert_memory(
    connection: sqlite3.Connection, keys: KeyMaterial, memory: Memory, *, table: str = "memories"
) -> None:
    connection.execute(
        f"INSERT INTO {table} (id, created_at, sort_key, kind_token, payload) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            memory.id,
            memory.created_at,
            canonical_sort_key(memory.created_at),
            index_token(keys.index_key, "kind", memory.kind),
            encode_payload(keys, memory),
        ),
    )


def insert_tags(connection: sqlite3.Connection, keys: KeyMaterial, memory: Memory) -> None:
    connection.executemany(
        "INSERT INTO memory_tags (memory_id, tag_token) VALUES (?, ?)",
        [(memory.id, token) for token in tag_tokens(keys, memory)],
    )


def write_metadata(connection: sqlite3.Connection, keys: KeyMaterial) -> None:
    connection.execute(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', ?)",
        (schema.CURRENT_VERSION_TEXT,),
    )
    connection.execute(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('key_id', ?)", (keys.key_id,)
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        (schema.CURRENT_VERSION_TEXT, utc_now()),
    )


def create_database(path: Path, master: bytes, project: dict[str, str]) -> None:
    """Create a new, empty schema 2.0 database."""
    keys = derive_keys(master)
    with db.connect(path, create=True) as connection:
        db.set_rollback_journal(connection)
        with db.transaction(connection):
            for statement in _statements(schema.CURRENT_DDL):
                connection.execute(statement)
            write_metadata(connection, keys)
            connection.execute(
                "INSERT INTO project (id, project_id, name, root_path, created_at) "
                "VALUES (1, ?, ?, ?, ?)",
                (
                    project["project_id"],
                    project["name"],
                    project["root_path"],
                    project["created_at"],
                ),
            )
    fs.harden_file(path)


def legacy_rows(connection: sqlite3.Connection, table: str = "memories") -> sqlite3.Cursor:
    return connection.execute(
        f"SELECT id, created_at, payload FROM {table} ORDER BY created_at DESC, id DESC"
    )


def decode_legacy_row(row: sqlite3.Row, master: bytes) -> Memory:
    memory = decode_row(row, master=master, keys=None)
    if memory.created_at != row["created_at"]:
        raise RepositoryError(f"Memory {display_id(row['id'])} timestamp is inconsistent")
    return memory


def legacy_memories(connection: sqlite3.Connection, master: bytes) -> list[Memory]:
    """Decode every 1.x row, checking identity and timestamp binding."""
    return [decode_legacy_row(row, master) for row in legacy_rows(connection).fetchall()]


def migrate_database(path: Path, master: bytes, *, root_path: str | None = None) -> schema.Version:
    """Convert a 1.x database to schema 2.0 in one transaction; return the old version.

    Every payload is decrypted with the 1.x scheme, validated and re-encrypted
    with the derived payload key; search tokens are recomputed with the
    derived, domain-separated index key. Rows are streamed, never all held in
    memory. Nothing is committed unless every row converts.
    """
    keys = derive_keys(master)
    with db.connect(path) as connection:
        version = schema.check_supported(schema.read_version(connection))
        if version == schema.CURRENT_VERSION:
            return version
        schema.check_shape(connection, version)
        db.set_rollback_journal(connection)
        fs.durable_step("migrate.journal-mode")
        with db.transaction(connection):
            # Every table is created from the canonical schema 2.0 statements,
            # whatever the 1.x layout looked like, and checked before COMMIT.
            for index in _LEGACY_INDEXES:
                connection.execute(f"DROP INDEX IF EXISTS {index}")
            for table in _LEGACY_DROPPED:
                connection.execute(f"DROP TABLE IF EXISTS {table}")
            for table, staged in _LEGACY_STAGING.items():
                if schema.table_exists(connection, table):
                    connection.execute(f"ALTER TABLE {table} RENAME TO {staged}")
            for statement in _statements(schema.CURRENT_DDL):
                connection.execute(statement)
            connection.execute(
                "INSERT INTO project (id, project_id, name, root_path, created_at) "
                "SELECT id, project_id, name, root_path, created_at FROM legacy_project "
                "WHERE id = 1"
            )
            for row in legacy_rows(connection, "legacy_memories"):
                memory = decode_legacy_row(row, master)
                insert_memory(connection, keys, memory)
                insert_tags(connection, keys, memory)
            if schema.table_exists(connection, "legacy_schema_migrations"):
                connection.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) "
                    "SELECT CAST(version AS TEXT), CAST(applied_at AS TEXT) "
                    "FROM legacy_schema_migrations "
                    "WHERE version IS NOT NULL AND applied_at IS NOT NULL"
                )
            write_metadata(connection, keys)
            if root_path is not None:
                connection.execute("UPDATE project SET root_path = ? WHERE id = 1", (root_path,))
            for staged in _LEGACY_STAGING.values():
                connection.execute(f"DROP TABLE IF EXISTS {staged}")
            schema.check_shape(connection, schema.CURRENT_VERSION)
            read_project(connection)
    return version


def migrate_locked(paths: VaultPaths) -> dict[str, str]:
    """Migrate the live vault after a verified pre-migration backup (exclusive lock held)."""
    with db.connect(paths.db) as connection:
        version = schema.check_supported(schema.read_version(connection))
    if version == schema.CURRENT_VERSION:
        return {"status": "already-current", "schema_version": schema.CURRENT_VERSION_TEXT}
    master = load_key(paths.key)
    try:
        with db.connect(paths.db) as connection:
            schema.check_shape(connection, version)
            read_project(connection)
            for row in legacy_rows(connection):
                decode_legacy_row(row, master)
    except RepositoryError as exc:
        raise RepositoryError(f"Schema migration failed; no changes were committed: {exc}") from exc
    from .archive import write_internal_backup

    backup_path = write_internal_backup(
        paths, master, f"pre-migration-{schema.format_version(version)}"
    )
    fs.durable_step("migrate.backup-written")
    try:
        migrate_database(paths.db, master, root_path=str(paths.root))
    except RepositoryError as exc:
        raise RepositoryError(f"Schema migration failed; no changes were committed: {exc}") from exc
    fs.harden_file(paths.db)
    fs.durable_step("migrate.committed")
    return {
        "status": "migrated",
        "from": schema.format_version(version),
        "schema_version": schema.CURRENT_VERSION_TEXT,
        "backup": str(backup_path),
    }


# --- Creating a vault ---------------------------------------------------------------


def new_project(root: Path, name: str | None) -> dict[str, str]:
    return {
        "project_id": str(uuid.uuid4()),
        "name": name or default_project_name(root.name),
        "root_path": str(root),
        "created_at": utc_now(),
    }


# Locks held on temporary directories this process is still using, so that a
# cleanup in another process never removes one that is in use.
_BUILDING: dict[Path, VaultLock] = {}
STALE_AFTER_SECONDS = 600
# How long a new temporary directory waits for its own lock (see make_locked_dir).
NEW_DIRECTORY_LOCK_WAIT = 5.0


def make_locked_dir(path: Path, *, lock_required: bool = True) -> Path:
    """Create a private, Git-ignored directory whose lock this process holds.

    The lock is held until the directory is installed, released or discarded;
    that is how cleanup tells a killed command's leftovers from a slow one.
    With ``lock_required=False`` (backup destinations, which may be network
    file systems without locks) the directory is used unlocked if locking is
    not supported; cleanup then never removes it, which is the safe side, and
    removing it is left to the user (see docs/backup-and-restore.md).
    """
    fs.make_private_dir(path)
    fs.ensure_self_ignoring(path)
    fs.write_new_file(path / LOCK_FILENAME, b"")
    # A cleanup run may hold the new lock for a moment while it checks the
    # directory; wait briefly for it. Only "locks are not supported" lets a
    # directory go unlocked, never "busy".
    lock = VaultLock(path, exclusive=True, timeout=NEW_DIRECTORY_LOCK_WAIT)
    try:
        lock.acquire()
    except VaultBusyError:
        raise
    except DiaristError:
        if lock_required:
            raise
        return path
    _BUILDING[path] = lock
    return path


def make_root_temp_dir(root: Path) -> Path:
    """A locked temporary directory next to where the vault will live."""
    return make_locked_dir(root / f"{ROOT_TEMP_PREFIX}{uuid.uuid4().hex}")


def _stop_building(temporary: Path) -> None:
    lock = _BUILDING.pop(temporary, None)
    if lock is not None:
        # Refresh the lock file's time first: cleanup re-checks it after taking
        # the lock, so it cannot mistake this directory for an abandoned one.
        try:
            os.utime(temporary / LOCK_FILENAME)
        except FileNotFoundError:
            pass
        lock.release()


def discard_locked_dir(temporary: Path, *, best_effort: bool = False) -> None:
    """Release and delete a locked temporary directory.

    ``best_effort``: the work is already done (a backup was published), so a
    directory that cannot be removed right now is left for cleanup instead
    of turning success into an error.
    """
    _stop_building(temporary)
    try:
        if temporary.exists():
            fs.remove_tree(temporary)
    except OSError:
        if not best_effort:
            raise


discard_root_temp_dir = discard_locked_dir


def stale_dir(directory: Path) -> bool:
    """Untouched for ten minutes: judged by the lock file if there is one, else the directory."""
    marker = directory / LOCK_FILENAME
    target = marker if marker.exists() else directory
    return time.time() - target.lstat().st_mtime >= STALE_AFTER_SECONDS


def remove_if_abandoned(directory: Path) -> bool:
    """Delete a temporary directory if it is stale and no process holds its lock."""
    if fs.is_link(directory) or not directory.is_dir() or not stale_dir(directory):
        return False
    if (directory / LOCK_FILENAME).exists():
        lock = VaultLock(directory, exclusive=True, timeout=0, create=False)
        try:
            lock.acquire()
        except DiaristError:
            return False
        try:
            abandoned = stale_dir(directory)
        finally:
            lock.release()
        if not abandoned:
            return False
    fs.remove_tree(directory)
    return True


def install_root_temp_dir(temporary: Path, paths: VaultPaths) -> None:
    """Atomically turn a fully prepared temporary directory into the vault."""
    fs.fsync_dir(temporary)
    fs.durable_step("install.staged")
    # Windows cannot rename a directory while a file in it is open.
    _stop_building(temporary)
    try:
        if paths.dirname != STORAGE_DIRNAME or select_paths(paths.root) != paths:
            raise RepositoryError(
                "The vault name changed during installation. Check 'diarist status'."
            )
        _rename_directory(temporary, paths.storage)
    except OSError as exc:
        if paths.storage.exists():
            raise RepositoryError(f"Diarist is already initialized at {paths.storage}") from exc
        raise
    fs.fsync_dir(paths.root)
    fs.durable_step("install.renamed")


def _rename_directory(source: Path, destination: Path) -> None:
    """Rename; on Windows, retry briefly while another process has a file in it open.

    A concurrent `verify --repair` may hold the lock file open for a moment to
    check whether the directory is abandoned, and Windows refuses to rename a
    directory that holds an open file.
    """
    attempts = 20 if sys.platform == "win32" else 1
    for attempt in range(attempts):
        try:
            os.rename(source, destination)
            return
        except PermissionError:
            if attempt == attempts - 1 or destination.exists():
                raise
            time.sleep(0.05)  # pragma: windows-only


def refuse_legacy_leftovers(root: Path) -> None:
    leftovers = legacy_restore_leftovers(root)
    if leftovers:
        try:
            ignore_legacy_restore_leftovers(root)  # they hold a key
        except (DiaristError, OSError):
            pass
        names = ", ".join(path.name for path in leftovers)
        repair = shell_command("diarist", "verify", "--repair", str(root))
        raise RecoveryRequiredError(
            f"Diarist found an interrupted restore from Agent-Vault 1.0.0 ({names}). "
            f"Refusing to create a new vault over it. Run {repair} to put the last complete "
            "vault back."
        )


def initialize(root: Path, name: str | None = None) -> dict[str, str]:
    """Create a new vault atomically, refusing partial or duplicate state."""
    paths = vault_paths(root)
    name = validate_project_name(name)
    fs.reject_link(paths.storage, "Diarist storage directory")
    if paths.storage.exists():
        raise RepositoryError(f"Diarist is already initialized at {paths.storage}")
    refuse_legacy_leftovers(paths.root)
    project = new_project(paths.root, name)
    temporary: Path | None = None
    try:
        temporary = make_root_temp_dir(paths.root)
        master = generate_key()
        fs.write_new_file(temporary / KEY_FILENAME, master)
        create_database(temporary / DATABASE_FILENAME, master, project)
        install_root_temp_dir(temporary, paths)
        temporary = None
    except (OSError, sqlite3.Error) as exc:
        raise RepositoryError("Unable to initialize Diarist repository") from exc
    finally:
        if temporary is not None:
            try:
                discard_root_temp_dir(temporary)
            except OSError:
                pass
    return project


# --- Records -----------------------------------------------------------------------


def refresh_root_path(session: Session) -> None:
    """Keep the stored project path equal to where the vault actually is."""
    actual = str(session.paths.root)
    if session.project.get("root_path") != actual:
        session.connection.execute("UPDATE project SET root_path = ? WHERE id = 1", (actual,))


def tags_match(memory: Memory, tag: str) -> bool:
    wanted = normalize_token_value(tag)
    return any(normalize_token_value(item) == wanted for item in memory.tags)


def query_memories(
    session: Session,
    *,
    kind: str | None,
    tag: str | None,
    limit: int | None,
    offset: int,
) -> list[Memory]:
    connection = session.connection
    if session.legacy:
        memories = legacy_memories(connection, session.master)
        # Order by instant, then id, as schema 2.0 does (1.0.0 compared the
        # timestamp strings, which misorders mixed UTC offsets).
        memories.sort(
            key=lambda memory: (canonical_sort_key(memory.created_at), memory.id), reverse=True
        )
        matching = [
            memory
            for memory in memories
            if (kind is None or memory.kind == kind) and (tag is None or tags_match(memory, tag))
        ]
        end = None if limit is None else offset + limit
        return matching[offset:end]
    keys = session.current_keys
    conditions: list[str] = []
    params: list[object] = []
    if kind is not None:
        conditions.append("m.kind_token = ?")
        params.append(index_token(keys.index_key, "kind", kind))
    if tag is not None:
        conditions.append(
            "EXISTS (SELECT 1 FROM memory_tags mt WHERE mt.memory_id = m.id AND mt.tag_token = ?)"
        )
        params.append(index_token(keys.index_key, "tag", tag))
    query = "SELECT m.id, m.created_at, m.payload FROM memories m"
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY m.sort_key DESC, m.id DESC LIMIT ? OFFSET ?"
    params.extend([limit if limit is not None else -1, offset])
    result = []
    for row in connection.execute(query, params).fetchall():
        memory = session.decode(row)
        if (kind is not None and memory.kind != kind) or (
            tag is not None and not tags_match(memory, tag)
        ):
            raise RepositoryError(
                "The search index does not match the encrypted memories; run "
                "'diarist verify --repair'"
            )
        result.append(memory)
    return result


def count_memories(session: Session) -> int:
    return int(session.connection.execute("SELECT COUNT(*) FROM memories").fetchone()[0])
