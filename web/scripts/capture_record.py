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
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUTPUT = REPO / "web" / "content" / "record.json"
PROJECT_NAME = "Checkout Service"
MEMORY = {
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


def capture(work: Path) -> dict[str, object]:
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
    fetch_text = run("fetch", str(project), "--pretty", cwd=work)
    version = run("--version", cwd=work).strip()
    database = project / ".agentvault" / "context.db"
    with closing(sqlite3.connect(database)) as connection:
        row = connection.execute(
            "SELECT id, created_at, sort_key, kind_token, payload FROM memories WHERE id = ?",
            (memory_id,),
        ).fetchone()
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    raw = database.read_bytes()
    row_id, created_at, sort_key, kind_token, payload = row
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
    start = raw.find(record)
    if start < 0 or raw.find(record, start + 1) >= 0:
        raise SystemExit("could not locate exactly one copy of the record in context.db")
    fields = []
    cursor = start
    names = [
        ("header", "Record header", "Column count and the type and length of each value.", False),
        ("id", "id", "Memory id. Plaintext.", True),
        ("created_at", "created_at", "Creation time as recorded. Plaintext.", True),
        ("sort_key", "sort_key", "The same instant in UTC, used for ordering. Plaintext.", True),
        (
            "kind_token",
            "kind_token",
            "HMAC-SHA-256 of the kind under a derived key. Equal kinds give equal tokens.",
            False,
        ),
        (
            "payload",
            "payload",
            "Fernet token: the whole memory as JSON, encrypted (AES-128-CBC) and authenticated "
            "(HMAC-SHA-256).",
            False,
        ),
    ]
    for (key, label, note, plaintext), chunk in zip(names, [header, *values], strict=True):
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
        "record_hex": record.hex(),
        "fields": fields,
        "tag_tokens": tag_rows,
        "fetch_output": fetch_text,
        "memory": fetched["memories"][0],
        "project": fetched["project"],
    }


def check(data: dict[str, object]) -> None:
    record = bytes.fromhex(str(data["record_hex"]))
    fields = data["fields"]
    assert isinstance(fields, list) and len(fields) == 6
    assert sum(int(field["length"]) for field in fields) == len(record)
    memory = data["memory"]
    assert isinstance(memory, dict)
    id_field = fields[1]
    start = int(id_field["offset"]) - int(data["record_offset"])
    assert record[start : start + int(id_field["length"])].decode() == memory["id"]
    assert memory["content"] == MEMORY["content"]
    assert MEMORY["content"].encode() not in record
    assert json.loads(str(data["fetch_output"]))["memories"][0] == memory


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        check(json.loads(OUTPUT.read_text("utf-8")))
        return 0
    work = Path(tempfile.gettempdir()) / "agent-vault-capture"
    if work.exists():
        shutil.rmtree(work)
    try:
        data = capture(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    check(data)
    OUTPUT.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "utf-8")
    size = len(bytes.fromhex(str(data["record_hex"])))
    print(f"captured {size} bytes at offset {data['record_offset']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
