"""Internal database schema: versions, layout and shape checks.

Versions are compared numerically as ``(major, minor)`` tuples. Agent-Vault
1.0.0 compared them as strings; it still refuses ``2.0`` because ``"2.0" >
"1.1"``, which is what makes old clients stop cleanly on a migrated vault.
"""

from __future__ import annotations

import re
import sqlite3

from .errors import RepositoryError

Version = tuple[int, int]

CURRENT_VERSION: Version = (2, 0)
LEGACY_VERSIONS: frozenset[Version] = frozenset({(1, 0), (1, 1)})
SUPPORTED_VERSIONS: frozenset[Version] = LEGACY_VERSIONS | {CURRENT_VERSION}

_VERSION = re.compile(r"(\d{1,6})\.(\d{1,6})", re.ASCII)

CURRENT_DDL = """
CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);
CREATE TABLE project (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    project_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE memories (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    sort_key TEXT NOT NULL,
    kind_token TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE memory_tags (
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE CASCADE,
    tag_token TEXT NOT NULL,
    PRIMARY KEY (memory_id, tag_token)
);
CREATE INDEX memories_sort_idx ON memories(sort_key DESC, id DESC);
CREATE INDEX memories_kind_token_idx ON memories(kind_token);
CREATE INDEX memory_tags_tag_token_idx ON memory_tags(tag_token);
"""

MEMORIES_COLUMNS = ("id", "created_at", "sort_key", "kind_token", "payload")

_CURRENT_TABLES = {
    "metadata": {"key", "value"},
    "schema_migrations": {"version", "applied_at"},
    "project": {"id", "project_id", "name", "root_path", "created_at"},
    "memories": set(MEMORIES_COLUMNS),
    "memory_tags": {"memory_id", "tag_token"},
}

# Tables a 1.x database may contain, and the columns every 1.x vault has.
_LEGACY_OPTIONAL_TABLES = {"metadata", "schema_migrations", "memory_tags"}
_LEGACY_REQUIRED = {
    "project": {"id", "project_id", "name", "root_path", "created_at"},
    "memories": {"id", "created_at", "payload"},
}
_LEGACY_INDEXES = {
    "memories_created_at_idx",
    "memories_kind_token_idx",
    "memory_tags_tag_token_idx",
}


def format_version(version: Version) -> str:
    return f"{version[0]}.{version[1]}"


CURRENT_VERSION_TEXT = format_version(CURRENT_VERSION)


def parse_version(text: object) -> Version:
    if not isinstance(text, str) or not _VERSION.fullmatch(text):
        raise RepositoryError(f"Unsupported database schema version: {str(text)[:20]!r}")
    major, minor = text.split(".")
    return int(major), int(minor)


def table_exists(connection: sqlite3.Connection, table: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    return row is not None


def read_version(connection: sqlite3.Connection) -> Version:
    """Read the internal schema version; 1.x vaults without metadata are 1.0."""
    if not table_exists(connection, "metadata"):
        return (1, 0)
    row = connection.execute("SELECT value FROM metadata WHERE key = 'schema_version'").fetchone()
    return (1, 0) if row is None else parse_version(row[0])


def check_supported(version: Version) -> Version:
    if version > CURRENT_VERSION:
        raise RepositoryError(
            f"Database schema version {format_version(version)} is newer than this release; "
            "upgrade Agent-Vault to open it"
        )
    if version not in SUPPORTED_VERSIONS:
        raise RepositoryError(f"Unsupported database schema version: {format_version(version)}")
    return version


def _objects(connection: sqlite3.Connection) -> list[tuple[str, str]]:
    return [
        (str(row[0]), str(row[1]))
        for row in connection.execute("SELECT type, name FROM sqlite_master").fetchall()
        if not str(row[1]).startswith("sqlite_autoindex_")
    ]


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in connection.execute(f'PRAGMA table_info("{table}")').fetchall()}


# Constraints every layout (1.x and 2.0) has: the primary key of each table, and
# the tag rows' reference to their memory. Without them rows could be duplicated
# or orphaned, which neither the index check nor decryption would notice.
_PRIMARY_KEYS = {
    "metadata": ("key",),
    "schema_migrations": ("version",),
    "project": ("id",),
    "memories": ("id",),
    "memory_tags": ("memory_id", "tag_token"),
}


def _primary_key(connection: sqlite3.Connection, table: str) -> tuple[str, ...]:
    rows = connection.execute(f'PRAGMA table_info("{table}")').fetchall()
    return tuple(str(row[1]) for row in sorted((row for row in rows if row[5]), key=lambda r: r[5]))


def _check_constraints(connection: sqlite3.Connection, tables: set[str], message: str) -> None:
    for table in tables & set(_PRIMARY_KEYS):
        if _primary_key(connection, table) != _PRIMARY_KEYS[table]:
            raise RepositoryError(message)
    if "memory_tags" in tables:
        references = [
            (str(row[2]), str(row[3]), str(row[4]), str(row[6]).upper())
            for row in connection.execute('PRAGMA foreign_key_list("memory_tags")').fetchall()
        ]
        if references != [("memories", "memory_id", "id", "CASCADE")]:
            raise RepositoryError(message)


_AROUND_PUNCTUATION = re.compile(r"\s*([(),])\s*")
_QUOTED_TABLE_NAME = re.compile(r'^CREATE TABLE "([a-z_]+)"')


def _normalized(sql: str) -> str:
    """A statement with layout-only differences removed.

    SQLite stores each CREATE statement as it was written, and rewrites a
    renamed table's statement with the new name in quotes. Whitespace (which
    never joins two words when removed next to punctuation) and the quotes
    around that one table name are therefore ignored. Nothing else is:
    quotes elsewhere can turn keywords into a type name and drop constraints.
    """
    compact = _AROUND_PUNCTUATION.sub(r"\1", " ".join(sql.split()))
    return _QUOTED_TABLE_NAME.sub(r"CREATE TABLE \1", compact)


def _canonical_objects() -> set[tuple[str, str, str]]:
    """``(type, name, statement)`` for every object CURRENT_DDL creates."""
    objects = set()
    for statement in (part.strip() for part in CURRENT_DDL.split(";")):
        if statement:
            kind = "index" if statement.upper().startswith("CREATE INDEX") else "table"
            objects.add((kind, statement.split()[2], _normalized(statement)))
    return objects


def check_shape(connection: sqlite3.Connection, version: Version) -> None:
    """Refuse databases whose layout is not one Agent-Vault produced.

    This keeps a crafted database (for example inside a backup archive) from
    bringing triggers, views, unexpected tables, or tables stripped of their
    key constraints into the vault.
    """
    objects = _objects(connection)
    tables = {name for kind, name in objects if kind == "table"}
    indexes = {name for kind, name in objects if kind == "index"}
    others = [name for kind, name in objects if kind not in {"table", "index"}]
    if others:
        raise RepositoryError("Agent-Vault database contains unexpected triggers or views")
    if version == CURRENT_VERSION:
        # Schema 2.0 databases are only ever created from CURRENT_DDL (new
        # vaults and migrations alike), so every statement must match it:
        # this also rules out CHECK constraints, collations or index changes
        # that a crafted database could carry.
        found = {
            (str(kind), str(name), _normalized(str(sql)))
            for kind, name, sql in connection.execute(
                "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL"
            ).fetchall()
        }
        if found != _canonical_objects() or tables != set(_CURRENT_TABLES):
            raise RepositoryError("Agent-Vault database layout does not match schema 2.0")
        _check_constraints(
            connection, tables, "Agent-Vault database layout does not match schema 2.0"
        )
        return
    unexpected = tables - set(_LEGACY_REQUIRED) - _LEGACY_OPTIONAL_TABLES
    if unexpected or not set(_LEGACY_REQUIRED) <= tables or not indexes <= _LEGACY_INDEXES:
        raise RepositoryError("Agent-Vault database layout is not a recognized 1.x layout")
    for table, columns in _LEGACY_REQUIRED.items():
        if not columns <= _columns(connection, table):
            raise RepositoryError("Agent-Vault database layout is not a recognized 1.x layout")
    _check_constraints(
        connection, tables, "Agent-Vault database layout is not a recognized 1.x layout"
    )
