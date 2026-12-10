"""Compare a real 1.1 CLI installation with an installed Diarist 2.x release."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def check_upgrade(old: Path, new: Path) -> None:
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        project = base / "project"
        project.mkdir()
        archive = base / "original.zip"
        restored = base / "restored"

        def run(cli: Path, *args: str | Path) -> bytes:
            return subprocess.check_output([cli, *args], cwd=project)

        assert run(old, "--version").strip().endswith(b" 1.1.0")
        run(old, "init", ".", "--name", "Upgrade proof")
        for kind in ("decision", "constraint", "note"):
            run(old, "record", f"Original {kind}", "--kind", kind, "--tag", "upgrade")
        run(old, "backup", archive)
        before = base / "original-fetch.json"
        before.write_bytes(run(old, "fetch"))
        memories = json.loads(before.read_bytes())["memories"]
        assert len(memories) == 3
        assert (project / ".agentvault").is_dir()
        assert json.loads(run(new, "migrate-name"))["status"] == "renamed"
        assert run(new, "fetch") == before.read_bytes()
        assert json.loads(run(new, "migrate-name"))["status"] == "already-current"
        run(new, "restore", archive, "--path", restored)
        assert json.loads(run(new, "fetch", restored))["memories"] == memories
        assert json.loads(run(new, "verify", restored))["memory_count"] == len(memories)
        print("All three original memories match after migration and backup restore.")


if __name__ == "__main__":
    check_upgrade(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
