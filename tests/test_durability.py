"""An acknowledged change survives a power loss right after the command exits.

With SQLite's rollback journal, a transaction commits when the journal file is
deleted. Until that deletion reaches the disk, a power loss brings the journal
back as "hot" and the next open rolls the transaction back. `synchronous =
FULL` does not sync the directory after the deletion; `EXTRA` does.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent_vault import db
from tests.helpers import cli_env, run_cli

SQLITE_EXTRA = 3


def test_every_connection_syncs_the_journal_deletion(tmp_path: Path) -> None:
    with db.connect(tmp_path / "x.db", create=True) as connection:
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == SQLITE_EXTRA
    with db.connect(tmp_path / "x.db", read_only=True) as connection:
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == SQLITE_EXTRA


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("strace") is None, reason="needs strace on Linux"
)
def test_record_syncs_the_directory_before_it_acknowledges(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    trace = tmp_path / "trace.txt"
    result = subprocess.run(
        [
            "strace",
            "-f",
            "-e",
            "trace=openat,unlink,unlinkat,fsync,fdatasync,write",
            "-o",
            str(trace),
            sys.executable,
            "-m",
            "agent_vault",
            "record",
            "durable",
            "--path",
            str(root),
        ],
        env=cli_env(),
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    lines = trace.read_text("utf-8").splitlines()
    unlinked = max(
        i for i, line in enumerate(lines) if re.search(r"unlink(at)?\(.*db-journal", line)
    )
    acknowledged = next(i for i, line in enumerate(lines) if 'write(1, "{' in line)
    storage = os.fspath(root / ".agentvault")
    directory_fds = {
        match.group(1)
        for line in lines
        if (match := re.search(rf'openat\(AT_FDCWD, "{re.escape(storage)}", .*\) = (\d+)', line))
    }
    synced = [
        line
        for line in lines[unlinked:acknowledged]
        if (match := re.search(r"f(?:data)?sync\((\d+)\)", line))
        and match.group(1) in directory_fds
    ]
    assert synced, "the journal deletion was not synced before the acknowledgement"
