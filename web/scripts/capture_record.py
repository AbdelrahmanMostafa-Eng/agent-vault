"""Capture one real record for the website: its bytes on disk and its fetch JSON.

    python web/scripts/capture_record.py            # writes web/content/record.json
    python web/scripts/capture_record.py --check    # validates the committed capture

Everything shown in the record view comes from this script running the real
CLI (``python -m agent_vault`` from this repository) on synthetic data in a
temporary directory. Nothing is typed in by hand. The ciphertext differs on
every run because the key and the Fernet IV are random; the key itself is never
written out.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
OUTPUT = REPO / "web" / "content" / "record.json"
PROJECT_NAME = "Checkout Service"
MEMORY: dict[str, Any] = {
    "content": "Use SQLite for the local memory store: one file to back up, no server to run.",
    "kind": "decision",
    "tags": ["storage", "architecture"],
    "source": "docs/adr-003.md",
}


def run(*args: str, cwd: Path) -> str:
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    result = subprocess.run(
        [sys.executable, "-m", "agent_vault", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"agent-vault {' '.join(args)} failed: {result.stderr}")
    return result.stdout


def varint(value: int) -> bytes:
    """SQLite variable-length integer (big-endian, 7 bits per byte)."""
    if value <= 0x7F:
        return bytes([value])
    groups = []
    while value:
        groups.append(value & 0x7F)
        value >>= 7
    groups.reverse()
    return bytes([group | 0x80 for group in groups[:-1]] + [groups[-1]])


def text_serial(value: str) -> int:
    return 2 * len(value.encode("utf-8")) + 13


def capture(work: Path) -> dict[str, Any]:
    project = work / "checkout-service"
    project.mkdir(parents=True)
    run("init", str(project), "--name", PROJECT_NAME, cwd=work)
    tags = [part for tag in MEMORY["tags"] for part in ("--tag", tag)]
    recorded = json.loads(
        subprocess.run(
            [
                sys.executable,
                "-m",
                "agent_vault",
                "record",
                "--stdin",
                "--kind",
                MEMORY["kind"],
                *tags,
                "--source",
                MEMORY["source"],
                "--path",
                str(project),
            ],
            input=MEMORY["content"],
            env=dict(os.environ, PYTHONPATH=str(REPO / "src")),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    memory_id = recorded["memory"]["id"]
    fetch_text = run("fetch", ".", "--pretty", cwd=project)
    version = run("--version", cwd=work).strip()
    database = project / ".agentvault" / "context.db"
    with closing(sqlite3.connect(database)) as connection:
        row = connection.execute(
            "SELECT id, created_at, sort_key, kind_token, payload, rowid "
            "FROM memories WHERE id = ?",
            (memory_id,),
        ).fetchone()
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    raw = database.read_bytes()
    row_id, created_at, sort_key, kind_token, payload, rowid = row
    serials = [
        text_serial(row_id),
        text_serial(created_at),
        text_serial(sort_key),
        text_serial(kind_token),
        2 * len(payload) + 12,
    ]
    body = b"".join(varint(serial) for serial in serials)
    header = varint(len(body) + 1) + body
    values = [
        row_id.encode(),
        created_at.encode(),
        sort_key.encode(),
        kind_token.encode(),
        bytes(payload),
    ]
    record = header + b"".join(values)
    # A table b-tree leaf cell: the record's size and the row's rowid, then the record.
    prefix = varint(len(record)) + varint(rowid)
    cell = prefix + record
    start = raw.find(cell)
    if start < 0 or raw.find(cell, start + 1) >= 0:
        raise SystemExit("could not locate exactly one copy of the row in context.db")
    # The first 12 characters of a Fernet token are base64 for its version byte
    # and the 64-bit time it was made; neither is encrypted.
    token = bytes(payload)
    token_header, sealed = token[:12], token[12:]
    decoded = base64.urlsafe_b64decode(token_header)
    made = datetime.datetime.fromtimestamp(
        int.from_bytes(decoded[1:9], "big"), datetime.timezone.utc
    )
    fields = []
    cursor = start
    names = [
        (
            "cell",
            "Cell prefix",
            f"The size of the record that follows ({len(record)} bytes) and SQLite's "
            "internal row number. "
            "Readable without the key.",
            True,
        ),
        (
            "header",
            "Record header",
            "Its own length, then the type and length of each value, which gives away the "
            "payload's size. Readable without the key.",
            True,
        ),
        ("id", "id", "Memory id. Plaintext.", True),
        ("created_at", "created_at", "Creation time as recorded. Plaintext.", True),
        ("sort_key", "sort_key", "The same instant in UTC, used for ordering. Plaintext.", True),
        (
            "kind_token",
            "kind_token",
            "HMAC-SHA-256 of the kind under a derived key. It hides the kind, but equal kinds "
            "give equal tokens.",
            False,
        ),
        (
            "token_header",
            "Token header",
            f"Start of the Fernet token: base64 of version byte 0x{decoded[0]:02x} and the time "
            f"it was encrypted, {made:%Y-%m-%d %H:%M:%S} UTC. Readable without the key.",
            True,
        ),
        (
            "payload",
            "payload",
            "Rest of the Fernet token: a random IV, the whole memory as JSON encrypted with "
            "AES-128-CBC, and an HMAC-SHA-256 tag. Its length shows roughly how long the "
            "memory is.",
            False,
        ),
    ]
    chunks = [prefix, header, *values[:4], token_header, sealed]
    for (key, label, note, plaintext), chunk in zip(names, chunks, strict=True):
        fields.append(
            {
                "key": key,
                "label": label,
                "note": note,
                "plaintext": plaintext,
                "offset": cursor,
                "length": len(chunk),
            }
        )
        cursor += len(chunk)
    fetched = json.loads(fetch_text)
    tag_rows = []
    with closing(sqlite3.connect(database)) as connection:
        tag_rows = [
            row[0]
            for row in connection.execute(
                "SELECT tag_token FROM memory_tags WHERE memory_id = ? ORDER BY tag_token",
                (memory_id,),
            )
        ]
    return {
        "captured_with": version,
        "command": "agent-vault fetch . --pretty",
        "database_bytes": len(raw),
        "page_size": page_size,
        "record_offset": start,
        "record_hex": cell.hex(),
        "fields": fields,
        "tag_tokens": tag_rows,
        "fetch_output": fetch_text,
        "memory": fetched["memories"][0],
        "project": fetched["project"],
    }


def check(data: dict[str, Any]) -> None:
    """The capture agrees with itself: offsets, lengths, the id and the token time."""
    record = bytes.fromhex(str(data["record_hex"]))
    fields = data["fields"]
    assert [field["key"] for field in fields] == [
        "cell",
        "header",
        "id",
        "created_at",
        "sort_key",
        "kind_token",
        "token_header",
        "payload",
    ]
    assert sum(int(field["length"]) for field in fields) == len(record)
    base = int(data["record_offset"])
    assert int(data["database_bytes"]) % int(data["page_size"]) == 0
    assert base + len(record) <= int(data["database_bytes"])
    cursor = base
    for field in fields:
        assert int(field["offset"]) == cursor, field["key"]
        cursor += int(field["length"])

    def value(key: str) -> bytes:
        field = next(field for field in fields if field["key"] == key)
        offset = int(field["offset"]) - base
        return record[offset : offset + int(field["length"])]

    memory = data["memory"]
    assert value("id").decode() == memory["id"]
    assert value("created_at").decode() == memory["created_at"]
    header = base64.urlsafe_b64decode(value("token_header"))
    made = datetime.datetime.fromtimestamp(
        int.from_bytes(header[1:9], "big"), datetime.timezone.utc
    )
    note = next(field["note"] for field in fields if field["key"] == "token_header")
    assert f"{made:%Y-%m-%d %H:%M:%S} UTC" in note
    assert memory["content"] == MEMORY["content"]
    assert MEMORY["content"].encode() not in record
    assert json.loads(str(data["fetch_output"]))["memories"][0] == memory


def shape(data: dict[str, Any]) -> dict[str, Any]:
    """Everything in a capture that does not change from run to run.

    Ids, times, tokens and ciphertext are random; sizes, offsets, notes and the
    memory's own fields are not.
    """
    timeless = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d")
    varying = {"id", "created_at", "project_id", "root_path"}

    def steady(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: "*" if key in varying else steady(item) for key, item in value.items()}
        if isinstance(value, list):
            return [steady(item) for item in value]
        return value

    return {
        "captured_with": data["captured_with"],
        "command": data["command"],
        "database_bytes": data["database_bytes"],
        "page_size": data["page_size"],
        "record_offset": data["record_offset"],
        "record_bytes": len(str(data["record_hex"])) // 2,
        "fields": [
            {
                **{key: field[key] for key in ("key", "label", "plaintext", "length")},
                "note": timeless.sub("TIME", str(field["note"])),
                "offset": int(field["offset"]) - int(data["record_offset"]),
            }
            for field in data["fields"]
        ],
        "tag_tokens": len(data["tag_tokens"]),
        "fetch_output": steady(json.loads(str(data["fetch_output"]))),
        "memory": steady(data["memory"]),
        "project": steady(data["project"]),
    }


def capture_fresh() -> dict[str, Any]:
    # A fixed path, so the root_path shown on the site reads cleanly.
    work = Path(tempfile.gettempdir()) / "agent-vault-capture"
    if work.exists():
        shutil.rmtree(work)
    try:
        data = capture(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    check(data)
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        committed = json.loads(OUTPUT.read_text("utf-8"))
        check(committed)
        fresh = capture_fresh()
        if shape(committed) != shape(fresh):
            print(
                "web/content/record.json does not match a fresh capture from this CLI; "
                "run python web/scripts/capture_record.py",
                file=sys.stderr,
            )
            return 1
        print("record.json matches a fresh capture")
        return 0
    data = capture_fresh()
    OUTPUT.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "utf-8")
    size = len(bytes.fromhex(str(data["record_hex"])))
    print(f"captured {size} bytes at offset {data['record_offset']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
