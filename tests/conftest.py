"""Shared fixtures for the Agent-Vault test suite."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from agent_vault.crypto import KeyMaterial, derive_keys, encrypt_payload, load_key
from agent_vault.models import Memory
from agent_vault.storage import database_path, initialize, key_path
from agent_vault.validation import canonical_sort_key


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    initialize(root, "Test Project")
    return root


def make_memory(
    memory_id: str = "memory-1",
    *,
    kind: str = "decision",
    content: str = "Use SQLite",
    tags: tuple[str, ...] = ("storage", "architecture"),
    created_at: str = "2026-01-01T00:00:00Z",
) -> Memory:
    return Memory(memory_id, kind, content, tags, "design.md", "private", created_at)


def vault_keys(root: Path) -> KeyMaterial:
    return derive_keys(load_key(key_path(root)))


def sql(root: Path, statement: str, params: tuple[object, ...] = ()) -> None:
    """Run one statement directly against a vault database (simulating outside edits)."""
    with closing(sqlite3.connect(database_path(root))) as connection:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute(statement, params)
        connection.commit()


def sql_value(root: Path, statement: str, params: tuple[object, ...] = ()) -> object:
    with closing(sqlite3.connect(database_path(root))) as connection:
        row = connection.execute(statement, params).fetchone()
    return None if row is None else row[0]


def insert_raw_memory(
    root: Path,
    memory_id: str,
    payload: bytes | dict[str, object],
    *,
    created_at: str = "2026-01-01T00:00:00Z",
    kind_token: str = "bad",
) -> None:
    """Insert a row bypassing validation; dict payloads are encrypted with the vault's key."""
    if isinstance(payload, dict):
        payload = encrypt_payload(vault_keys(root).payload, json.dumps(payload))
    sql(
        root,
        "INSERT INTO memories (id, created_at, sort_key, kind_token, payload) "
        "VALUES (?, ?, ?, ?, ?)",
        (memory_id, created_at, canonical_sort_key(created_at), kind_token, payload),
    )
