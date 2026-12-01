"""Run the Agent-Vault CLI, killing the process at a chosen crash point.

    python tests/crash_driver.py trace -- CLI ARGS...
    python tests/crash_driver.py crash STEP OCCURRENCE -- CLI ARGS...
    python tests/crash_driver.py interrupt STEP OCCURRENCE -- CLI ARGS...

``trace`` runs the command normally and prints every crash point it passes
(``STEP name`` on standard error). ``crash`` exits the process immediately
with ``os._exit`` - no cleanup, no ``finally`` blocks, open files and SQLite
transactions abandoned, as with ``kill -9`` - the n-th time the named point
is reached. ``interrupt`` raises ``KeyboardInterrupt`` there instead, which
is what Python's SIGINT handler does when Ctrl+C arrives during that step:
every exception handler and ``finally`` block runs.
"""

from __future__ import annotations

import os
import sys

import agent_vault.fs as fs

CRASH_EXIT_CODE = 86


def main() -> int:
    separator = sys.argv.index("--")
    mode, options, cli_args = sys.argv[1], sys.argv[2:separator], sys.argv[separator + 1 :]
    seen: dict[str, int] = {}

    def hook(name: str) -> None:
        seen[name] = seen.get(name, 0) + 1
        if mode == "trace":
            print(f"STEP {name} {seen[name]}", file=sys.stderr, flush=True)
        elif name == options[0] and seen[name] == int(options[1]):
            if mode == "interrupt":
                raise KeyboardInterrupt
            os._exit(CRASH_EXIT_CODE)

    fs.durable_step = hook
    from agent_vault.cli import main as cli_main

    return cli_main(cli_args)


if __name__ == "__main__":
    raise SystemExit(main())
