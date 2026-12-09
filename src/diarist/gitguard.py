"""Detect whether Git can see vault files or backups.

Diarist makes every vault directory ignore itself (a ``.gitignore``
containing ``*``), so ``git add -A`` skips it. That cannot undo a commit made
earlier, so these helpers report vault files that Git already tracks and
backups written where Git would pick them up.

Git is looked up only in absolute ``PATH`` entries, so a ``git`` program in the
current directory (which Windows would otherwise try first, and which an empty
or relative ``PATH`` entry means everywhere) is never run: the project may be an
untrusted clone. Git is run locally with a five-second timeout, without a
terminal prompt, and with repository configuration that could start other
programs (``fsmonitor``, hooks) overridden. If Git is not installed or the path
is not in a work tree, the helpers return ``None`` or ``False`` and nothing is
reported.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

_TIMEOUT_SECONDS = 5
_SAFE_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "core.untrackedCache=false",
)


def git_executable() -> str | None:
    """The first ``git`` program in an absolute ``PATH`` entry, or ``None``."""
    name = "git.exe" if sys.platform == "win32" else "git"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        candidate = os.path.join(entry, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes] | None:
    executable = git_executable()
    if executable is None:
        return None
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        return subprocess.run(
            [executable, *_SAFE_CONFIG, "-C", str(cwd), *args],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def tracked_vault_files(root: Path) -> list[str] | None:
    """List vault paths under ``root`` that are in the Git index, or ``None`` if unknown."""
    result = _git(
        [
            "ls-files",
            "-z",
            "--cached",
            "--",
            ".diarist",
            ".diarist.*",
            ".agentvault",
            ".agentvault.*",
        ],
        root,
    )
    if result is None or result.returncode != 0:
        return None
    return sorted(item for item in result.stdout.decode("utf-8", "replace").split("\0") if item)


def exposed_to_git(path: Path) -> bool:
    """Whether ``path`` lies in a Git work tree and is not ignored there."""
    parent = path.parent
    inside = _git(["rev-parse", "--is-inside-work-tree"], parent)
    if inside is None or inside.returncode != 0 or inside.stdout.strip() != b"true":
        return False
    check = _git(["check-ignore", "-q", "--no-index", "--", path.name], parent)
    return check is not None and check.returncode == 1


TRACKED_WARNING = (
    "Git already tracks Diarist files ({files}). Anyone with the repository history can "
    "decrypt the memories committed with that key. Remove them from the index with "
    "'{command}', and treat the key as exposed: rotate-key protects "
    "only future data, not copies already committed."
)


def tracked_warning(tracked: list[str]) -> str:
    """The warning for ``tracked``, naming a command that removes exactly those paths."""
    tops = sorted({item.split("/", 1)[0] for item in tracked})
    words = ["git", "rm", "-r", "--cached", "--", *tops]
    command = subprocess.list2cmdline(words) if sys.platform == "win32" else shlex.join(words)
    return TRACKED_WARNING.format(files=", ".join(tracked[:5]), command=command)
