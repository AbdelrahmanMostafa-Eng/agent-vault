"""A worker for the multiprocess stress tests: run random CLI commands in a loop.

    python tests/stress_worker.py ROOT LOG SECONDS SEED MODE [ARCHIVE...]

MODE ``mixed`` records, fetches, verifies, rotates, backs up, migrates and
forgets its own memories. MODE ``fetch`` only fetches. MODE ``restore``
alternates ``restore --force`` between the given archives. Every command's
outcome is appended to LOG as one JSON line.

A worker runs for SECONDS, then keeps going until it has run
``STRESS_MIN_COMMANDS`` commands; with ``STRESS_RUN_UNTIL`` set to a path it
runs until that file exists instead. Either way it stops
``STRESS_GRACE_SECONDS`` (default 120) after SECONDS, so a slow machine gets
enough samples and a stuck one still ends.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import random
import sys
import time
from pathlib import Path

from agent_vault.cli import main


def run(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def worker() -> None:
    root, log_path, seconds, seed, mode = sys.argv[1:6]
    archives = sys.argv[6:]
    rng = random.Random(int(seed))
    deadline = time.monotonic() + float(seconds)
    hard_deadline = deadline + float(os.environ.get("STRESS_GRACE_SECONDS", "120"))
    minimum = int(os.environ.get("STRESS_MIN_COMMANDS", "0"))
    until = os.environ.get("STRESS_RUN_UNTIL")
    mine: list[str] = []
    counter = 0

    def keep_going() -> bool:
        now = time.monotonic()
        if now >= hard_deadline:
            return False
        if until:
            return not Path(until).exists()
        return now < deadline or counter < minimum

    with open(log_path, "a", encoding="utf-8") as log:

        def note(**entry: object) -> None:
            log.write(json.dumps(entry) + "\n")
            log.flush()

        while keep_going():
            counter += 1
            if mode == "fetch":
                choice = "fetch"
            elif mode == "restore":
                choice = "restore"
            else:
                choice = rng.choices(
                    [
                        "record",
                        "fetch",
                        "verify",
                        "rotate",
                        "backup",
                        "forget",
                        "status",
                        "migrate",
                    ],
                    weights=[30, 30, 8, 5, 5, 8, 8, 6],
                )[0]
            if choice == "record":
                code, out, err = run(
                    "record", f"{seed}-{counter}", "--tag", f"w{seed}", "--path", root
                )
                memory_id = json.loads(out)["memory"]["id"] if code == 0 else None
                if memory_id:
                    mine.append(memory_id)
                note(op="record", code=code, id=memory_id, err=err[-300:])
            elif choice == "fetch":
                started = time.time()
                code, out, err = run("fetch", root)
                ids = [m["id"] for m in json.loads(out)["memories"]] if code == 0 else None
                note(op="fetch", code=code, ids=ids, started=started, err=err[-300:])
            elif choice == "verify":
                code, _, err = run("verify", root)
                note(op="verify", code=code, err=err[-300:])
            elif choice == "rotate":
                code, _, err = run("rotate-key", root)
                note(op="rotate", code=code, err=err[-300:])
            elif choice == "backup":
                archive = str(Path(log_path).parent / f"backup-{seed}-{counter}.zip")
                code, _, err = run("backup", archive, "--path", root)
                note(op="backup", code=code, archive=archive, err=err[-300:])
            elif choice == "forget" and mine:
                victim = mine.pop(rng.randrange(len(mine)))
                code, _, err = run("forget", victim, "--path", root)
                note(op="forget", code=code, id=victim, err=err[-300:])
            elif choice == "status":
                code, _, err = run("status", root)
                note(op="status", code=code, err=err[-300:])
            elif choice == "migrate":
                code, _, err = run("migrate", root)
                note(op="migrate", code=code, err=err[-300:])
            elif choice == "restore":
                archive = archives[counter % len(archives)]
                code, _, err = run("restore", archive, "--path", root, "--force")
                note(op="restore", code=code, archive=archive, err=err[-300:])


if __name__ == "__main__":
    worker()
