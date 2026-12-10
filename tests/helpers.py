"""Shared helpers for the Diarist test suite."""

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


def restrict_tree(root: Path) -> None:
    """Give copied vault files the owner-only access Diarist itself creates.

    On POSIX this is mode 0700/0600; on Windows a copied file inherits the
    folder's access-control list, so the same owner-only DACL is applied.
    """
    from diarist import fs

    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            continue
        if path.is_dir():
            fs.harden_dir(path)
        elif path.is_file():
            fs.harden_file(path)


def copy_vault_tree(source: Path, destination: Path) -> Path:
    shutil.copytree(source, destination, symlinks=True)
    restrict_tree(destination)
    return destination


def copy_fixture(case: str, destination: Path) -> Path:
    """Copy a 1.0.0 fixture project root, restoring dot-prefixed names and private modes."""

    def copy(source: Path, target: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        for entry in sorted(source.iterdir()):
            name = "." + entry.name[4:] if entry.name.startswith("dot-") else entry.name
            if entry.is_dir():
                copy(entry, target / name)
            else:
                shutil.copyfile(entry, target / name)

    copy(FIXTURES / case / "root", destination)
    for child in destination.iterdir():
        if child.is_dir():
            restrict_tree(child)
            from diarist import fs

            fs.harden_dir(child)
    return destination


def fixture_archive(case: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FIXTURES / case / "agent-vault-backup.zip", destination)
    return destination


def cli_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    # DIARIST_TEST_SRC lets the suite run its CLI tests against another
    # source tree (used to show that regression tests fail on 1.0.0).
    env["PYTHONPATH"] = env.get(
        "DIARIST_TEST_SRC", env.get("AGENT_VAULT_TEST_SRC", str(REPO / "src"))
    )
    env.setdefault("DIARIST_LOCK_TIMEOUT", env.get("AGENT_VAULT_LOCK_TIMEOUT", "20"))
    env.pop("DIARIST_DEBUG", None)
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
    """Run ``python -m diarist`` in a subprocess against the working tree."""
    result = subprocess.run(
        [sys.executable, "-m", "diarist", *args],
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
    """Hold the vault operation lock from this process, as another diarist would."""
    lock_path = storage / ".operation.lock"
    if IS_WINDOWS:
        from diarist.locking import VaultLock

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
