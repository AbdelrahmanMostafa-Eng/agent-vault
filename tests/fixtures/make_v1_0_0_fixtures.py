"""Generate Agent-Vault 1.0.0 compatibility fixtures.

This script must run against the *unmodified* 1.0.0 release (commit 3b2baca),
installed into its own virtual environment, never against the working tree:

    git worktree add /tmp/av-1.0.0 3b2baca
    python -m venv /tmp/venv-1.0.0
    /tmp/venv-1.0.0/bin/pip install /tmp/av-1.0.0
    /tmp/venv-1.0.0/bin/python -I tests/fixtures/make_v1_0_0_fixtures.py \
        --out tests/fixtures/v1.0.0 --pinned-source /tmp/av-1.0.0/src/agent_vault

Every vault uses synthetic data and a freshly generated throwaway key. The
fixtures are committed so that tests never need network access or the old
release to verify compatibility.

Layout: each case directory contains ``fixture.json`` (what 1.0.0 reported
about the case) and ``root/``, a copy of the project root. Entries whose names
start with ``.`` are stored with a ``dot-`` prefix so that the repository's own
``.gitignore`` rules for live vaults do not apply; tests map them back.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import agent_vault
from agent_vault.crypto import encrypt, load_key
from agent_vault.lifecycle import backup, rotate_key
from agent_vault.models import Memory
from agent_vault.storage import (
    add_memory,
    database_path,
    fetch_state,
    initialize,
    key_path,
)

PINNED_COMMIT = "3b2baca519a8d2f7f00d87d855a7c69ca727dd64"

LARGE_CONTENT = "".join(
    f"line {index:05d}: synthetic overflow-page content\n" for index in range(5000)
)

MEMORIES = (
    Memory(
        "fixture-0001",
        "decision",
        "Use SQLite for the local memory store.",
        ("storage", "architecture"),
        "design.md",
        "normal",
        "2026-08-20T09:00:00Z",
    ),
    Memory(
        "fixture-0002",
        "fact",
        "Multiline\ncontent with tabs\tand unicode: 第一行 ✓ émoji-free",
        ("unicode-✓", "fact"),
        None,
        "private",
        "2026-08-21T10:30:00Z",
    ),
    Memory(
        "fixture-0003",
        "constraint",
        "The service must remain offline-capable.",
        ("architecture",),
        "planning.md",
        "secret",
        "2026-08-21T10:30:00Z",
    ),
    Memory(
        "fixture-0004",
        "todo",
        LARGE_CONTENT,
        (),
        "generator",
        "normal",
        "2026-08-22T00:00:00Z",
    ),
    Memory(
        "fixture-0005",
        "note",
        "A note tagged like a kind.",
        ("decision", "note"),
        None,
        "normal",
        "2026-08-23T12:00:00Z",
    ),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_root(source: Path, destination: Path) -> None:
    """Copy a project root, renaming dot-entries so Git does not ignore them."""
    destination.mkdir(parents=True)
    for entry in sorted(source.iterdir()):
        name = f"dot-{entry.name[1:]}" if entry.name.startswith(".") else entry.name
        target = destination / name
        if entry.is_dir():
            _copy_root_tree(entry, target)
        else:
            shutil.copy2(entry, target)


def _copy_root_tree(source: Path, destination: Path) -> None:
    destination.mkdir()
    for entry in sorted(source.iterdir()):
        name = f"dot-{entry.name[1:]}" if entry.name.startswith(".") else entry.name
        target = destination / name
        if entry.is_dir():
            _copy_root_tree(entry, target)
        else:
            shutil.copy2(entry, target)


def _listing(root: Path) -> list[str]:
    return sorted(
        str(path.relative_to(root)).replace(os.sep, "/")
        for path in root.rglob("*")
        if path.is_file()
    )


def _fetch_json(root: Path) -> dict[str, object]:
    state = fetch_state(root).to_dict()
    # 1.0.0 leaks SQLite connections (defect M1). Collect them now so that a
    # later garbage collection cannot checkpoint or delete WAL files that a
    # crashed subprocess left behind while this script copies them.
    gc.collect()
    return state


def _write_case(out: Path, name: str, root: Path, info: dict[str, object]) -> None:
    case = out / name
    if case.exists():
        shutil.rmtree(case)
    case.mkdir(parents=True)
    _copy_root(root, case / "root")
    info = {"case": name, "generated_by": "agent-vault 1.0.0", **info}
    info["files"] = _listing(root)
    (case / "fixture.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n")


def _populated_vault(root: Path, *, large: bool = False) -> None:
    """Create a populated vault; crash cases use an 8 KiB overflow-page memory."""
    initialize(root, "Fixture Project")
    for memory in MEMORIES:
        if memory.id == "fixture-0004" and not large:
            memory = Memory(
                memory.id,
                memory.kind,
                memory.content[:8192],
                memory.tags,
                memory.source,
                memory.sensitivity,
                memory.created_at,
            )
        add_memory(root, memory)
    gc.collect()


def make_schema_1_1(out: Path, work: Path) -> Path:
    root = work / "schema-1.1"
    root.mkdir()
    _populated_vault(root, large=True)
    state = _fetch_json(root)
    _write_case(
        out,
        "schema-1.1",
        root,
        {
            "description": "Vault created and populated by 1.0.0 (internal schema 1.1).",
            "schema_version": "1.1",
            "fetch": state,
        },
    )
    return root


def make_schema_1_0(out: Path, work: Path) -> None:
    """Build the legacy 1.0 layout exactly as 1.0.0's own upgrader recognizes it.

    1.0.0 can no longer create schema 1.0 directly, so this follows the
    construction in 1.0.0's test suite: drop the metadata table, the tag index
    table and the kind token column, then insert payloads encrypted by 1.0.0.
    """
    root = work / "schema-1.0"
    root.mkdir()
    initialize(root, "Legacy Fixture")
    key = load_key(key_path(root))
    connection = sqlite3.connect(database_path(root))
    connection.execute("DROP TABLE metadata")
    connection.execute("DROP INDEX memories_kind_token_idx")
    connection.execute("DROP TABLE memory_tags")
    connection.execute("ALTER TABLE memories DROP COLUMN kind_token")
    connection.execute("DROP TABLE schema_migrations")
    for memory in MEMORIES[:3]:
        payload = encrypt(key, json.dumps(memory.to_dict(), separators=(",", ":"), sort_keys=True))
        connection.execute(
            "INSERT INTO memories (id, created_at, payload) VALUES (?, ?, ?)",
            (memory.id, memory.created_at, payload),
        )
    connection.commit()
    connection.close()
    info = {
        "description": "Legacy internal schema 1.0 (no metadata table, no keyed indexes).",
        "schema_version": "1.0",
        "memories": [memory.to_dict() for memory in MEMORIES[:3]],
        "project_name": "Legacy Fixture",
    }
    _write_case(out, "schema-1.0", root, info)


def make_backup(out: Path, work: Path, source: Path) -> None:
    archive_dir = work / "backup-v1"
    archive_dir.mkdir()
    archive = archive_dir / "agent-vault-backup.zip"
    result = backup(source, archive)
    case = out / "backup-v1"
    if case.exists():
        shutil.rmtree(case)
    case.mkdir(parents=True)
    shutil.copy2(archive, case / "agent-vault-backup.zip")
    info = {
        "case": "backup-v1",
        "generated_by": "agent-vault 1.0.0",
        "description": "1.0.0 backup archive (format version 1) of the schema-1.1 fixture.",
        "backup_result": result,
        "fetch": _fetch_json(source),
        "archive_sha256": _sha256(case / "agent-vault-backup.zip"),
    }
    (case / "fixture.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n")


def make_hot_wal(out: Path, work: Path) -> None:
    """Capture a vault whose last acknowledged memory exists only in the WAL."""
    root = work / "hot-wal"
    root.mkdir()
    initialize(root, "Hot WAL Fixture")
    add_memory(root, MEMORIES[0])
    holder = sqlite3.connect(database_path(root))
    holder.execute("PRAGMA wal_autocheckpoint = 0")
    holder.execute("SELECT COUNT(*) FROM memories").fetchone()
    add_memory(root, MEMORIES[1])
    wal = Path(f"{database_path(root)}-wal")
    if not wal.exists() or wal.stat().st_size == 0:
        raise SystemExit("expected a non-empty WAL file")
    gc.collect()
    snapshot = work / "hot-wal-snapshot"
    shutil.copytree(root, snapshot)
    holder.close()
    info = {
        "description": (
            "Copy of a 1.0.0 vault taken while another connection held the database open: "
            "the second memory is committed but present only in context.db-wal."
        ),
        "schema_version": "1.1",
        "memories": [MEMORIES[0].to_dict(), MEMORIES[1].to_dict()],
    }
    _write_case(out, "hot-wal", snapshot, info)


CRASH_DRIVER = r"""
import os, sys, shutil
from pathlib import Path
import agent_vault.lifecycle as lifecycle
mode, target, root = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
calls = 0
real_replace = os.replace
real_copy2 = shutil.copy2
def crashing_replace(src, dst, *a, **k):
    global calls
    calls += 1
    if calls == target:
        os._exit(91)
    return real_replace(src, dst, *a, **k)
def truncating_copy2(src, dst, *a, **k):
    if str(dst).endswith("old.db"):
        with open(src, "rb") as s, open(dst, "wb") as d:
            d.write(s.read(100))
        os._exit(92)
    return real_copy2(src, dst, *a, **k)
if mode == "rotate":
    lifecycle.os.replace = crashing_replace
    lifecycle.rotate_key(root)
elif mode == "rotate-truncated-copy":
    lifecycle.shutil.copy2 = truncating_copy2
    lifecycle.rotate_key(root)
elif mode == "restore":
    lifecycle.os.replace = crashing_replace
    lifecycle.restore(root, Path(sys.argv[4]), overwrite=True)
print("completed")
"""


def _run_crash(mode: str, target: int, root: Path, *extra: str) -> int:
    result = subprocess.run(
        [sys.executable, "-I", "-c", CRASH_DRIVER, mode, str(target), str(root), *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode


def make_rotation_crashes(out: Path, work: Path) -> None:
    """Kill 1.0.0's rotate_key just before each os.replace call it makes."""
    descriptions = {
        1: "before the first journal write ('prepared', memory_count 0) is renamed into place",
        2: "before the second 'prepared' journal write; old.db/old.key/new.db/new.key exist",
        3: "before context.db is renamed to live.db",
        4: "after context.db was renamed to live.db, before new.db became context.db",
        5: "after the database swap, before context.key is renamed to live.key",
        6: "after context.key was renamed to live.key, before new.key became context.key",
        7: "after both swaps, before the 'committed' journal write",
    }
    for target, description in descriptions.items():
        root = work / f"rotation-crash-{target}"
        root.mkdir()
        _populated_vault(root)
        before = _fetch_json(root)
        code = _run_crash("rotate", target, root)
        if code != 91:
            raise SystemExit(f"rotation crash {target} exited with {code}")
        _write_case(
            out,
            f"rotation-crash-{target}",
            root,
            {
                "description": f"1.0.0 rotate-key killed {description}.",
                "schema_version": "1.1",
                "fetch_before_rotation": before,
            },
        )
    root = work / "rotation-crash-truncated-old-db"
    root.mkdir()
    _populated_vault(root)
    before = _fetch_json(root)
    code = _run_crash("rotate-truncated-copy", 0, root)
    if code != 92:
        raise SystemExit(f"truncated-copy crash exited with {code}")
    _write_case(
        out,
        "rotation-crash-truncated-old-db",
        root,
        {
            "description": (
                "1.0.0 rotate-key killed while copying context.db to old.db: the journal says "
                "'prepared' and old.db holds only the first 100 bytes."
            ),
            "schema_version": "1.1",
            "fetch_before_rotation": before,
        },
    )


def make_rotated(out: Path, work: Path) -> None:
    """A vault after a *successful* 1.0.0 rotate-key (its search tokens keep the old key)."""
    root = work / "rotated-1.1"
    root.mkdir()
    _populated_vault(root)
    rotate_key(root)
    gc.collect()
    _write_case(
        out,
        "rotated-1.1",
        root,
        {
            "description": (
                "Vault after a successful 1.0.0 rotate-key. 1.0.0 re-encrypted the payloads but "
                "kept kind/tag tokens computed with the old key, so its --kind/--tag filters "
                "return nothing."
            ),
            "schema_version": "1.1",
            "fetch": _fetch_json(root),
        },
    )


def make_restore_crash(out: Path, work: Path) -> None:
    """Kill 1.0.0's restore --force between its two directory renames."""
    source = work / "restore-source"
    source.mkdir()
    initialize(source, "Archive Project")
    add_memory(source, MEMORIES[2])
    archive = work / "restore-archive.zip"
    backup(source, archive)
    root = work / "restore-crash"
    root.mkdir()
    _populated_vault(root)
    before = _fetch_json(root)
    code = _run_crash("restore", 2, root, str(archive))
    if code != 91:
        raise SystemExit(f"restore crash exited with {code}")
    _write_case(
        out,
        "restore-crash",
        root,
        {
            "description": (
                "1.0.0 restore --force killed after moving .agentvault to "
                ".agentvault.previous-* and before installing the staged copy."
            ),
            "schema_version": "1.1",
            "fetch_before_restore": before,
            "archive_fetch": fetch_state(source).to_dict(),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--pinned-source", required=True, type=Path)
    parser.add_argument("--only", action="append", help="Generate only these cases")
    args = parser.parse_args()
    if agent_vault.__version__ != "1.0.0":
        raise SystemExit("fixtures must be generated with agent-vault 1.0.0")
    installed = Path(agent_vault.__file__).parent
    provenance: dict[str, object] = {
        "pinned_commit": PINNED_COMMIT,
        "agent_vault_version": agent_vault.__version__,
        "python": sys.version.split()[0],
        "modules": {},
    }
    for module in sorted(args.pinned_source.glob("*.py")):
        installed_copy = installed / module.name
        if _sha256(module) != _sha256(installed_copy):
            raise SystemExit(f"installed {module.name} differs from the pinned source")
        provenance["modules"][module.name] = _sha256(module)  # type: ignore[index]
    out: Path = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="av-fixtures-") as temporary:
        work = Path(temporary).resolve()
        selected = set(args.only or [])
        if not selected:
            source = make_schema_1_1(out, work)
            make_schema_1_0(out, work)
            make_backup(out, work, source)
            make_hot_wal(out, work)
            make_rotation_crashes(out, work)
            make_restore_crash(out, work)
        if not selected or "rotated-1.1" in selected:
            make_rotated(out, work)
    (out / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(f"fixtures written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
