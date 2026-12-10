"""Multiprocess stress: many diarist processes on one vault at the same time."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.helpers import REPO, cli_env, copy_fixture, memories_of, run_cli

WORKER = REPO / "tests" / "stress_worker.py"
SECONDS = float(
    os.environ.get("DIARIST_STRESS_SECONDS", os.environ.get("AGENT_VAULT_STRESS_SECONDS", "8"))
)


def _start(
    root: Path,
    log: Path,
    seed: int,
    mode: str,
    *archives: Path,
    minimum: int = 0,
    until: Path | None = None,
) -> subprocess.Popen[bytes]:
    extra = {"DIARIST_LOCK_TIMEOUT": "120", "STRESS_MIN_COMMANDS": str(minimum)}
    if until is not None:
        extra["STRESS_RUN_UNTIL"] = str(until)
    return subprocess.Popen(
        [
            sys.executable,
            str(WORKER),
            str(root),
            str(log),
            str(SECONDS),
            str(seed),
            mode,
            *map(str, archives),
        ],
        env=cli_env(extra),
    )


def _entries(logs: list[Path]) -> list[dict[str, object]]:
    entries = []
    for log in logs:
        if log.exists():
            entries += [json.loads(line) for line in log.read_text().splitlines()]
    return entries


@pytest.mark.parametrize("start", ["new", "legacy-1.1"])
def test_mixed_operations_from_many_processes(tmp_path: Path, start: str) -> None:
    if start == "new":
        root = tmp_path / "project"
        root.mkdir()
        assert run_cli("init", str(root)).returncode == 0
        initial: set[str] = set()
    else:
        root = copy_fixture("schema-1.1", tmp_path / "project")
        initial = {memory["id"] for memory in memories_of(run_cli("fetch", str(root)))}
    logs = [tmp_path / f"worker-{seed}.jsonl" for seed in range(6)]
    # Each worker runs at least 7 commands, so a slow machine (where upgrading
    # the 1.0.0 vault can hold the lock for the whole timed run) still reaches
    # the 40 commands checked below.
    workers = [_start(root, log, seed, "mixed", minimum=7) for seed, log in enumerate(logs)]
    for worker in workers:
        assert worker.wait(timeout=SECONDS + 300) == 0
    entries = _entries(logs)
    counts: dict[str, int] = {}
    for entry in entries:
        counts[str(entry["op"])] = counts.get(str(entry["op"]), 0) + 1
    print(f"stress {start}: {len(entries)} commands {counts}")
    assert len(entries) >= 40, counts
    failures = [entry for entry in entries if entry["code"] != 0]
    assert not failures, failures[:5]
    recorded = {str(entry["id"]) for entry in entries if entry["op"] == "record"}
    forgotten = {str(entry["id"]) for entry in entries if entry["op"] == "forget"}
    assert recorded, "the workers recorded nothing"
    final = {memory["id"] for memory in memories_of(run_cli("fetch", str(root)))}
    assert final == (initial | recorded) - forgotten
    assert run_cli("verify", str(root)).returncode == 0
    for entry in entries:
        if entry["op"] == "backup":
            target = tmp_path / f"restored-{Path(str(entry['archive'])).stem}"
            result = run_cli("restore", str(entry["archive"]), "--path", str(target))
            assert result.returncode == 0, result.stderr
            break


def test_readers_never_see_a_half_restored_vault(tmp_path: Path) -> None:
    sources = []
    for name, contents in (("a", ["one", "two"]), ("b", ["three"])):
        source = tmp_path / f"source-{name}"
        source.mkdir()
        assert run_cli("init", str(source), "--name", name).returncode == 0
        for text in contents:
            assert run_cli("record", text, "--path", str(source)).returncode == 0
        archive = tmp_path / f"{name}.zip"
        assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
        sources.append((archive, {m["id"] for m in memories_of(run_cli("fetch", str(source)))}))
    root = tmp_path / "project"
    assert run_cli("restore", str(sources[0][0]), "--path", str(root)).returncode == 0
    restore_log = tmp_path / "restore.jsonl"
    fetch_logs = [tmp_path / f"fetch-{seed}.jsonl" for seed in range(4)]
    # The restorer runs until every reader has done its share, so each fetch
    # overlaps restores even where readers rarely win the lock (Windows).
    stop = tmp_path / "stop"
    restorer = _start(root, restore_log, 99, "restore", *(a for a, _ in sources), until=stop)
    readers = [_start(root, log, seed, "fetch", minimum=5) for seed, log in enumerate(fetch_logs)]
    try:
        reader_codes = [reader.wait(timeout=SECONDS + 300) for reader in readers]
    finally:
        stop.touch()
    assert restorer.wait(timeout=SECONDS + 300) == 0
    assert reader_codes == [0] * len(readers)
    allowed = [ids for _, ids in sources]
    fetches = _entries(fetch_logs)
    restores = _entries([restore_log])
    print(f"restore race: {len(restores)} restores, {len(fetches)} concurrent fetches")
    # Results first: a burst of fast failures would otherwise show up only as
    # an unexpected count.
    failed = [entry for entry in restores + fetches if entry["code"] != 0]
    assert not failed, failed[:3]
    assert len(fetches) >= 20 and len(restores) >= 3, (len(fetches), len(restores))
    for entry in fetches:
        assert set(entry["ids"]) in allowed, entry  # type: ignore[arg-type]
    assert run_cli("verify", str(root)).returncode == 0
