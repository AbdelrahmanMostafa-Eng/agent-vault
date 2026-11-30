"""Public persistence API (stable names from 1.0.0) over the vault state machine."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from . import db, schema
from .errors import RepositoryError, ValidationError
from .locking import VaultLock
from .models import MEMORY_KINDS, Memory, ProjectState
from .validation import validate_limit, validate_memory, validate_offset, validate_tags
from .vault import (
    DATABASE_FILENAME,
    KEY_FILENAME,
    PUBLIC_SCHEMA_VERSION,
    STORAGE_DIRNAME,
    count_memories,
    initialize,
    insert_memory,
    insert_tags,
    migrate_locked,
    open_vault,
    query_memories,
    refresh_root_path,
    vault_paths,
)

DATABASE_SCHEMA_VERSION = schema.CURRENT_VERSION_TEXT

__all__ = [
    "DATABASE_FILENAME",
    "DATABASE_SCHEMA_VERSION",
    "KEY_FILENAME",
    "PUBLIC_SCHEMA_VERSION",
    "RepositoryError",
    "add_memory",
    "database_path",
    "database_schema_version",
    "ensure_initialized",
    "fetch_state",
    "initialize",
    "key_path",
    "list_memories",
    "memory_count",
    "repository_dir",
    "repository_lock",
    "upgrade_schema",
]


def repository_dir(root: Path) -> Path:
    return root / STORAGE_DIRNAME


def database_path(root: Path) -> Path:
    return repository_dir(root) / DATABASE_FILENAME


def key_path(root: Path) -> Path:
    return repository_dir(root) / KEY_FILENAME


@contextmanager
def repository_lock(root: Path, *, exclusive: bool = True) -> Iterator[None]:
    """Hold the vault operation lock (shared or exclusive)."""
    storage = repository_dir(root)
    if storage.is_symlink() or not storage.is_dir():
        raise RepositoryError("Agent-Vault repository is not initialized")
    with VaultLock(storage, exclusive=exclusive):
        yield


def ensure_initialized(root: Path) -> None:
    """Check that a complete, supported vault exists (recovering interrupted operations)."""
    with open_vault(root, write=False):
        pass


def upgrade_schema(root: Path) -> dict[str, str]:
    """Migrate a 1.x vault to the current schema (after an automatic backup)."""
    paths = vault_paths(root)
    with open_vault(paths, write=True, migrate=False):
        pass
    with VaultLock(paths.storage, exclusive=True):
        return migrate_locked(paths)


def add_memory(root: Path, memory: Memory) -> Memory:
    """Validate, encrypt and persist one memory in a single transaction."""
    try:
        memory = validate_memory(memory)
    except ValidationError as exc:
        raise RepositoryError(str(exc)) from exc
    with open_vault(root, write=True) as session:
        keys = session.current_keys
        connection = session.connection
        try:
            with db.transaction(connection):
                insert_memory(connection, keys, memory)
                insert_tags(connection, keys, memory)
                refresh_root_path(session)
        except sqlite3.IntegrityError as exc:
            raise RepositoryError("A memory with this identifier already exists") from exc
        except sqlite3.DatabaseError as exc:
            raise RepositoryError(
                f"Unable to write memory to the Agent-Vault database: {db.translate(exc)}"
            ) from exc
        from .fs import durable_step

        durable_step("record.committed")
    return memory


def _filters(
    kind: str | None, tag: str | None, limit: int | None, offset: int
) -> tuple[str | None, int | None, int]:
    if kind is not None and kind not in MEMORY_KINDS:
        raise RepositoryError(f"kind must be one of: {', '.join(MEMORY_KINDS)}")
    try:
        normalized_tag = validate_tags((tag,))[0] if tag is not None else None
        return normalized_tag, validate_limit(limit), validate_offset(offset)
    except ValidationError as exc:
        raise RepositoryError(str(exc)) from exc


def list_memories(
    root: Path,
    *,
    kind: str | None = None,
    tag: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> tuple[Memory, ...]:
    """Return matching memories, newest first (``created_at``, then ``id``)."""
    normalized_tag, limit, offset = _filters(kind, tag, limit, offset)
    with open_vault(root, write=False) as session:
        return tuple(
            query_memories(session, kind=kind, tag=normalized_tag, limit=limit, offset=offset)
        )


def fetch_state(
    root: Path,
    *,
    kind: str | None = None,
    tag: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> ProjectState:
    """Return project metadata and matching memories as the stable JSON envelope."""
    normalized_tag, limit, offset = _filters(kind, tag, limit, offset)
    with open_vault(root, write=False) as session:
        project = dict(session.project)
        project["root_path"] = str(session.paths.root)
        memories = query_memories(
            session, kind=kind, tag=normalized_tag, limit=limit, offset=offset
        )
    return ProjectState(PUBLIC_SCHEMA_VERSION, project, tuple(memories))


def database_schema_version(root: Path) -> str:
    with open_vault(root, write=False) as session:
        return schema.format_version(session.version)


def memory_count(root: Path) -> int:
    with open_vault(root, write=False) as session:
        return count_memories(session)
