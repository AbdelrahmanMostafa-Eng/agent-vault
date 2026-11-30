"""Shared helpers for the Agent-Vault test suite."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "v1.0.0"
IS_WINDOWS = os.name == "nt"


def fixture_info(case: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / case / "fixture.json").read_text("utf-8"))
    return data


def copy_fixture(case: str, destination: Path) -> Path:
    """Copy a 1.0.0 fixture project root, restoring dot-prefixed names and private modes."""

    def copy(source: Path, target: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        if not IS_WINDOWS:
            target.chmod(0o700)
        for entry in sorted(source.iterdir()):
            name = "." + entry.name[4:] if entry.name.startswith("dot-") else entry.name
            if entry.is_dir():
                copy(entry, target / name)
            else:
                shutil.copyfile(entry, target / name)
                if not IS_WINDOWS:
                    (target / name).chmod(0o600)

    copy(FIXTURES / case / "root", destination)
    if not IS_WINDOWS:
        destination.chmod(0o755)
    return destination


def fixture_archive(case: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FIXTURES / case / "agent-vault-backup.zip", destination)
    return destination


def cli_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    # AGENT_VAULT_TEST_SRC lets the suite run its CLI tests against another
    # source tree (used to show that regression tests fail on 1.0.0).
    env["PYTHONPATH"] = os.environ.get("AGENT_VAULT_TEST_SRC", str(REPO / "src"))
    env.setdefault("AGENT_VAULT_LOCK_TIMEOUT", "20")
    env.pop("AGENT_VAULT_DEBUG", None)
    if extra:
        env.update(extra)
    return env


def run_cli(
    *args: str,
    env: dict[str, str] | None = None,
    timeout: float = 120,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run ``python -m agent_vault`` in a subprocess against the working tree."""
    result = subprocess.run(
        [sys.executable, "-m", "agent_vault", *args],
        env=cli_env(env),
        capture_output=True,
        timeout=timeout,
        input=input_bytes,
        check=False,
    )
    return subprocess.CompletedProcess(
        result.args,
        result.returncode,
        result.stdout.decode("utf-8", errors="replace"),
        result.stderr.decode("utf-8", errors="replace"),
    )


def memories_of(result: subprocess.CompletedProcess[str]) -> list[dict[str, Any]]:
    assert result.returncode == 0, result.stderr
    data: list[dict[str, Any]] = json.loads(result.stdout)["memories"]
    return data


def tree_digest(root: Path, *, only: tuple[str, ...] | None = None) -> dict[str, str]:
    """Map every regular file under ``root`` to its SHA-256 digest."""
    digests: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            relative = path.relative_to(root).as_posix()
            if only is not None and path.name not in only:
                continue
            digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


@contextlib.contextmanager
def hold_vault_lock(storage: Path, *, exclusive: bool = True) -> Iterator[None]:
    """Hold the vault operation lock from this process, as another agent-vault would."""
    lock_path = storage / ".operation.lock"
    if IS_WINDOWS:
        from agent_vault.locking import VaultLock

        with VaultLock(storage, exclusive=exclusive, timeout=5):
            yield
        return
    import fcntl

    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
