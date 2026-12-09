"""Smoke-test an installed Diarist (not the source tree) end to end.

Run with the interpreter of a clean virtual environment that has only the
built wheel installed:

    python -I scripts/smoke_test.py

It exercises the installed ``diarist`` console script and ``python -m
diarist`` in a temporary directory and exits non-zero on any failure.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path


def main() -> int:
    import diarist

    package = Path(diarist.__file__).resolve().parent
    assert "site-packages" in str(package), f"not an installed package: {package}"
    assert (package / "py.typed").is_file(), "py.typed is missing from the wheel"
    scripts = Path(sysconfig.get_path("scripts"))
    executable = shutil.which("diarist", path=str(scripts))
    assert executable, f"diarist console script not found in {scripts}"

    def run(*args: str, module: bool = False) -> dict[str, object]:
        command = [sys.executable, "-m", "diarist", *args] if module else [executable, *args]
        result = subprocess.run(
            command, capture_output=True, text=True, check=False, env=os.environ
        )
        if result.returncode != 0:
            raise SystemExit(f"{' '.join(args)} failed ({result.returncode}): {result.stderr}")
        return json.loads(result.stdout) if result.stdout.strip().startswith("{") else {}

    version = subprocess.run([executable, "--version"], capture_output=True, text=True, check=True)
    assert version.stdout.strip() == f"diarist {diarist.__version__}", version.stdout
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        project = base / "project"
        project.mkdir()
        run("init", str(project), "--name", "Smoke")
        (project / ".diarist").rename(project / ".agentvault")
        assert run("migrate-name", str(project))["status"] == "renamed"
        assert run("migrate", str(project))["status"] == "already-current"
        alias = shutil.which("agent-vault", path=str(scripts))
        assert alias
        result = subprocess.run([alias, "status", str(project)], capture_output=True, check=True)
        assert json.loads(result.stdout)["initialized"] and b"deprecated" in result.stderr
        run(
            "record",
            "Use SQLite for local memory",
            "--kind",
            "decision",
            "--tag",
            "storage",
            "--path",
            str(project),
        )
        state = run("fetch", str(project), "--kind", "decision", module=True)
        assert [m["content"] for m in state["memories"]] == ["Use SQLite for local memory"]  # type: ignore[index]
        assert run("verify", str(project))["status"] == "ok"
        archive = base / "backups" / "vault.zip"
        run("backup", str(archive), "--path", str(project))
        run("rotate-key", str(project))
        restored = base / "restored"
        run("restore", str(archive), "--path", str(restored))
        assert run("verify", str(restored))["memory_count"] == 1
        memory_id = state["memories"][0]["id"]  # type: ignore[index]
        run("forget", str(memory_id), "--path", str(project))
        assert run("status", str(project))["memory_count"] == 0
    print(f"smoke test passed: diarist {diarist.__version__} from {package}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
