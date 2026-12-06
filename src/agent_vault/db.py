"""The single owner of SQLite connections.

Every connection is opened through :func:`connect`, configured the same way,
and always closed. ``sqlite3.Connection`` used as a context manager only ends
a transaction; it never closes the connection, which is why 1.0.0 leaked one
connection per call.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePath
from urllib.parse import quote_from_bytes

from . import fs
from .errors import AgentVaultError, RepositoryError, VaultBusyError
from .fs import IS_DARWIN, reject_link

SQLITE_TIMEOUT_SECONDS = 5.0


def _uri(path: PurePath, mode: str) -> str:
    """The SQLite URI of a database file.

    ``Path.as_uri()`` turns a Windows network path (``\\\\server\\share\\...``)
    into ``file://server/share/...``, and SQLite refuses a URI with a host
    unless it was built with ``SQLITE_ALLOW_URI_AUTHORITY``, which Python's
    Windows build is not. Here the host is empty and the server stays in the
    path (``file:////server/share/...``), which names the same file; drive
    and POSIX paths come out as ``as_uri()`` writes them.
    """
    absolute = path if path.is_absolute() else Path(path).absolute()
    text = absolute.as_posix()
    if not text.startswith("/"):
        text = f"/{text}"  # C:/... -> /C:/...
    return f"file://{quote_from_bytes(os.fsencode(text), safe='/:')}?mode={mode}"


def translate(exc: sqlite3.Error) -> AgentVaultError:
    """Map a SQLite error to a safe, typed Agent-Vault error."""
    message = str(exc).lower()
    if "disk is full" in message or "disk full" in message:
        return RepositoryError("No space left on the device while writing the Agent-Vault database")
    if "readonly" in message or "read-only" in message:
        return RepositoryError(
            "The Agent-Vault database is read-only; check file permissions and whether the "
            "file system is mounted read-only"
        )
    if "locked" in message or "busy" in message:
        return VaultBusyError("The Agent-Vault database is busy; try again")
    if isinstance(exc, sqlite3.IntegrityError):
        return RepositoryError("The Agent-Vault database rejected an inconsistent change")
    return RepositoryError("Agent-Vault database is unavailable or corrupted")


def _translate_at(exc: sqlite3.Error, path: Path) -> AgentVaultError:
    """Like :func:`translate`, but explains a database that read-only storage cannot open."""
    if "unable to open" in str(exc).lower() and not os.access(path.parent, os.W_OK):
        return RepositoryError(
            "The Agent-Vault database cannot be opened from storage that is read-only for "
            "you. A vault in the Agent-Vault 1.0.0 format, or one an Agent-Vault 1.0.0 "
            "client has opened, uses SQLite's write-ahead log and needs write access to its "
            "folder; open it once where it is writable and run `agent-vault migrate`, which "
            "switches it to a format that can be read from read-only storage"
        )
    return translate(exc)


def _configure(connection: sqlite3.Connection, *, read_only: bool) -> None:
    connection.row_factory = sqlite3.Row
    pragmas = [
        "PRAGMA busy_timeout = 5000",
        "PRAGMA foreign_keys = ON",
        "PRAGMA secure_delete = ON",
        # EXTRA, not FULL: with a rollback journal the commit is the journal's
        # deletion, and only EXTRA syncs the directory after it, so a power loss
        # right after a command reports success cannot roll the change back.
        "PRAGMA synchronous = EXTRA",
        "PRAGMA trusted_schema = OFF",
        "PRAGMA cell_size_check = ON",
    ]
    if IS_DARWIN:  # pragma: darwin-only
        pragmas += ["PRAGMA fullfsync = ON", "PRAGMA checkpoint_fullfsync = ON"]
    for pragma in pragmas:
        connection.execute(pragma)
    if read_only:
        connection.execute("PRAGMA query_only = ON")


@contextmanager
def connect(
    path: Path, *, create: bool = False, read_only: bool = False
) -> Iterator[sqlite3.Connection]:
    """Open, configure, yield and always close a connection.

    ``create`` allows creating a missing database file (initialization only);
    otherwise a missing file is an error instead of a silently created empty
    database. ``read_only`` turns on ``query_only`` so a reader cannot write.
    SQLite errors raised inside the block are translated to typed errors.
    """
    reject_link(path, "Agent-Vault database")
    if not create and not path.is_file():
        raise RepositoryError("Agent-Vault repository is incomplete; restore or reinitialize it")
    try:
        connection = sqlite3.connect(
            _uri(path, "rwc" if create else "rw"),
            uri=True,
            timeout=SQLITE_TIMEOUT_SECONDS,
            isolation_level=None,
        )
    except sqlite3.Error as exc:
        raise _translate_at(exc, path) from exc
    try:
        _configure(connection, read_only=read_only)
        yield connection
    except sqlite3.Error as exc:
        raise _translate_at(exc, path) from exc
    finally:
        connection.close()


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[None]:
    """Run a write transaction that commits on success and rolls back otherwise."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
        fs.durable_step("sqlite.before-commit")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    connection.execute("COMMIT")
    fs.durable_step("sqlite.committed")


def set_rollback_journal(connection: sqlite3.Connection) -> None:
    """Switch to the rollback journal (no -wal/-shm sidecars) if needed.

    Requires that no other connection has the database open, which the
    exclusive vault lock guarantees.
    """
    mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    if mode != "delete":
        result = str(connection.execute("PRAGMA journal_mode = DELETE").fetchone()[0]).lower()
        if result != "delete":
            raise RepositoryError("Unable to switch the Agent-Vault database journal mode")


def integrity_problems(connection: sqlite3.Connection) -> list[str]:
    """Return SQLite structural and foreign-key problems (empty when healthy)."""
    problems = [
        str(row[0])
        for row in connection.execute("PRAGMA integrity_check").fetchall()
        if row[0] != "ok"
    ]
    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
        problems.append("foreign key check failed")
    return problems
