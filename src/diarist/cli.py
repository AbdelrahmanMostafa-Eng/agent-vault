"""Command-line interface for Diarist.

Exit codes: 0 success, 1 operational failure, 2 malformed usage, 130 when
interrupted with Ctrl+C. Successful commands print one JSON document on
standard output; failures print one ``diarist: error: ...`` line on
standard error and never a traceback, key, plaintext memory or ciphertext
(set ``DIARIST_DEBUG=1`` to see a traceback for an unexpected failure).
"""

from __future__ import annotations

import argparse
import os
import re
import sqlite3
import stat
import sys
import traceback
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

from . import __version__, fs
from .errors import DiaristError, UsageError, ValidationError, describe_os_error
from .gitguard import tracked_vault_files, tracked_warning
from .lifecycle import backup, forget, migrate, migrate_name, restore, rotate_key, status, verify
from .models import MEMORY_KINDS, SENSITIVITY_LEVELS, Memory, utc_now
from .output import emit_error, emit_json, emit_warning
from .storage import add_memory, fetch_state, initialize
from .validation import (
    MAX_CONTENT_LENGTH,
    MAX_PAGE_VALUE,
    normalize_root,
    validate_content,
    validate_project_name,
    validate_source,
    validate_tags,
)

__all__ = ["UsageError", "build_parser", "main", "run"]

_MAX_INPUT_BYTES = MAX_CONTENT_LENGTH * 4


class DiaristArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports usage errors instead of exiting."""

    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


_ASCII_INTEGER = re.compile(r"[+-]?[0-9]+")


def _integer(minimum: int, name: str):  # type: ignore[no-untyped-def]
    def parse(value: str) -> int:
        # ASCII digits only: int() also accepts other scripts' digits and "1_0".
        if not _ASCII_INTEGER.fullmatch(value.strip()):
            raise argparse.ArgumentTypeError(f"{name} must be an integer")
        number = int(value, 10)
        if number < minimum or number > MAX_PAGE_VALUE:
            raise argparse.ArgumentTypeError(
                f"{name} must be between {minimum} and {MAX_PAGE_VALUE}"
            )
        return number

    return parse


def _decode_input(data: bytes, label: str) -> str:
    if len(data) > _MAX_INPUT_BYTES:
        raise ValidationError(f"{label} exceeds {MAX_CONTENT_LENGTH} characters")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{label} must be valid UTF-8") from exc
    if len(text) > MAX_CONTENT_LENGTH:
        raise ValidationError(f"{label} exceeds {MAX_CONTENT_LENGTH} characters")
    return validate_content(text)


def _read_file_content(path_value: str) -> str:
    path = Path(path_value).expanduser()
    fs.reject_link(path, "content file")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError as exc:
        raise ValidationError("content file must be an existing regular file") from exc
    except OSError as exc:
        raise ValidationError("content file could not be read") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("content file must be an existing regular file")
        if info.st_size > _MAX_INPUT_BYTES:
            raise ValidationError(f"content file exceeds {MAX_CONTENT_LENGTH} characters")
        with os.fdopen(os.dup(fd), "rb") as handle:
            data = handle.read(_MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise ValidationError("content file could not be read") from exc
    finally:
        os.close(fd)
    return _decode_input(data, "content file")


PROJECT_HELP = "Project directory that holds .diarist (default: the current directory)."


def build_parser() -> argparse.ArgumentParser:
    parser = DiaristArgumentParser(
        prog="diarist",
        description="A local-first encrypted memory layer for AI agent project context.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(
        dest="command", required=True, parser_class=DiaristArgumentParser
    )

    init_parser = subparsers.add_parser("init", help="Create a new vault in a project directory")
    init_parser.add_argument("path", nargs="?", default=".", help=PROJECT_HELP)
    init_parser.add_argument(
        "--name", help="Human-readable project name (default: the directory name)."
    )

    record_parser = subparsers.add_parser("record", help="Encrypt and store one memory")
    record_parser.add_argument(
        "content",
        nargs="?",
        help=(
            "Memory text. It is visible in shell history and the process list; use --stdin "
            "or --file for anything sensitive."
        ),
    )
    content_input = record_parser.add_mutually_exclusive_group()
    content_input.add_argument(
        "--stdin", action="store_true", help="Read the memory text from standard input (UTF-8)."
    )
    content_input.add_argument(
        "--file", help="Read the memory text from a UTF-8 file; symlinks are refused."
    )
    record_parser.add_argument(
        "--kind", choices=MEMORY_KINDS, default="note", help="What kind of memory this is."
    )
    record_parser.add_argument(
        "--tag",
        action="append",
        default=[],
        help="Label for filtering; repeat for several (up to 32, stored in lower case).",
    )
    record_parser.add_argument(
        "--source", help="Where the memory came from, such as a file or an agent name."
    )
    record_parser.add_argument(
        "--sensitivity",
        choices=SENSITIVITY_LEVELS,
        default="normal",
        help="A label kept inside the encrypted payload; every memory is encrypted either way.",
    )
    record_parser.add_argument("--path", default=".", help=PROJECT_HELP)

    fetch_parser = subparsers.add_parser(
        "fetch", help="Print project metadata and matching memories as JSON"
    )
    fetch_parser.add_argument("path", nargs="?", default=".", help=PROJECT_HELP)
    fetch_parser.add_argument("--kind", choices=MEMORY_KINDS, help="Only memories of this kind.")
    fetch_parser.add_argument("--tag", help="Only memories that carry this tag.")
    fetch_parser.add_argument(
        "--limit",
        type=_integer(1, "limit"),
        help="Return at most this many memories (newest first).",
    )
    fetch_parser.add_argument(
        "--offset",
        type=_integer(0, "offset"),
        default=0,
        help="Skip this many matching memories first.",
    )
    fetch_parser.add_argument("--pretty", action="store_true", help="Indent the JSON.")

    for command, help_text in (
        ("status", "Report vault state without decrypting memories"),
        ("migrate", "Upgrade a 1.0.0 vault to the current format after an automatic backup"),
        ("migrate-name", "Verify and rename .agentvault to .diarist"),
        ("rotate-key", "Re-encrypt every memory under a newly generated key"),
    ):
        lifecycle_parser = subparsers.add_parser(command, help=help_text)
        lifecycle_parser.add_argument("path", nargs="?", default=".", help=PROJECT_HELP)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Check the key, database integrity, every encrypted payload and the search index",
    )
    verify_parser.add_argument("path", nargs="?", default=".", help=PROJECT_HELP)
    verify_parser.add_argument(
        "--repair",
        action="store_true",
        help=(
            "Also finish interrupted operations (including those left by 1.0.0), migrate, "
            "rebuild the search index and restrict file permissions."
        ),
    )

    forget_parser = subparsers.add_parser("forget", help="Permanently delete one memory by id")
    forget_parser.add_argument("id", help="The memory id, as printed by fetch or record.")
    forget_parser.add_argument("--path", default=".", help=PROJECT_HELP)

    backup_parser = subparsers.add_parser(
        "backup", help="Write a verified backup archive (it contains the key)"
    )
    backup_parser.add_argument(
        "archive", help="Destination ZIP file; must be outside every .diarist directory."
    )
    backup_parser.add_argument("--path", default=".", help=PROJECT_HELP)
    backup_parser.add_argument(
        "--force", action="store_true", help="Replace an existing archive at the destination."
    )

    restore_parser = subparsers.add_parser(
        "restore", help="Verify a backup archive completely, then install it"
    )
    restore_parser.add_argument("archive", help="Backup ZIP file written by diarist backup.")
    restore_parser.add_argument(
        "--path", default=".", help="Project directory to restore into (created if missing)."
    )
    restore_parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing vault; the replaced vault is kept in .diarist/backups.",
    )
    return parser


def _memory_content(args: argparse.Namespace) -> str:
    inputs = int(args.content is not None) + int(args.stdin) + int(args.file is not None)
    if inputs != 1:
        raise UsageError("record requires exactly one of CONTENT, --stdin, or --file")
    if args.stdin:
        stream = getattr(sys.stdin, "buffer", None)
        if stream is not None:
            return _decode_input(stream.read(_MAX_INPUT_BYTES + 1), "stdin content")
        text = sys.stdin.read(MAX_CONTENT_LENGTH + 1)
        if len(text) > MAX_CONTENT_LENGTH:
            raise ValidationError(f"stdin content exceeds {MAX_CONTENT_LENGTH} characters")
        return validate_content(text)
    if args.file:
        return _read_file_content(args.file)
    return validate_content(args.content)


def _warn_if_tracked(root: Path) -> None:
    tracked = tracked_vault_files(root)
    if tracked:
        emit_warning(tracked_warning(tracked))


def _emit_with_warnings(result: dict[str, object]) -> None:
    warnings = result.get("warnings")
    if isinstance(warnings, list):
        for warning in warnings:
            emit_warning(str(warning))
    emit_json(result, pretty=True)


def run(args: argparse.Namespace) -> int:
    if args.command == "init":
        root = normalize_root(Path(args.path))
        project = initialize(root, validate_project_name(args.name))
        emit_json({"status": "initialized", "project": project}, pretty=True)
        _warn_if_tracked(root)
        return 0

    if args.command == "record":
        content = _memory_content(args)
        memory = Memory(
            id=str(uuid.uuid4()),
            kind=args.kind,
            content=content,
            tags=validate_tags(args.tag),
            source=validate_source(args.source),
            sensitivity=args.sensitivity,
            created_at=utc_now(),
        )
        root = normalize_root(Path(args.path))
        add_memory(root, memory)
        emit_json({"status": "recorded", "memory": memory.to_dict()}, pretty=True)
        _warn_if_tracked(root)
        return 0

    if args.command == "fetch":
        state = fetch_state(
            normalize_root(Path(args.path)),
            kind=args.kind,
            tag=args.tag,
            limit=args.limit,
            offset=args.offset,
        )
        emit_json(state.to_dict(), pretty=args.pretty)
        return 0

    root_commands: dict[str, Callable[[Path], dict[str, object]]] = {
        "status": lambda root: status(root),
        "verify": lambda root: verify(root, repair=args.repair),
        "migrate": lambda root: migrate(root),
        "migrate-name": migrate_name,
        "rotate-key": lambda root: rotate_key(root),
    }
    if args.command in root_commands:
        _emit_with_warnings(root_commands[args.command](normalize_root(Path(args.path))))
        return 0
    if args.command == "forget":
        emit_json(forget(normalize_root(Path(args.path)), args.id), pretty=True)
        return 0
    if args.command == "backup":
        _emit_with_warnings(
            backup(normalize_root(Path(args.path)), Path(args.archive), overwrite=args.force)
        )
        return 0
    if args.command == "restore":
        emit_json(
            restore(
                normalize_root(Path(args.path), must_exist=False),
                Path(args.archive),
                overwrite=args.force,
            ),
            pretty=True,
        )
        return 0
    raise UsageError(f"unknown command: {args.command}")


def _emit_notices() -> None:
    from . import vault

    while vault.NOTICES:
        emit_warning(vault.NOTICES.pop(0))


def _silence_stdout() -> None:
    """After a broken pipe, stop Python from complaining again at shutdown."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    finally:
        _emit_notices()


def _main(argv: list[str] | None) -> int:
    try:
        args = build_parser().parse_args(argv)
        return run(args)
    except DiaristError as exc:
        emit_error(str(exc))
        return exc.exit_code
    except BrokenPipeError:
        _silence_stdout()
        return 1
    except KeyboardInterrupt:
        emit_error(
            "interrupted; each change to the vault is atomic, so the vault is consistent, but "
            "the command may have finished only some of its steps (for example an upgrade "
            "or a backup); check with 'diarist status' and 'diarist fetch'"
        )
        return 130
    except OSError as exc:
        emit_error(f"operation failed: {describe_os_error(exc)}")
        return 1
    except sqlite3.Error:
        emit_error("Diarist database is unavailable or corrupted")
        return 1
    except Exception as exc:  # noqa: BLE001 - the CLI promises no tracebacks
        if os.environ.get("DIARIST_DEBUG", os.environ.get("AGENT_VAULT_DEBUG")):
            traceback.print_exc()
        emit_error(
            f"internal error ({type(exc).__name__}); nothing was printed from the vault. "
            "Set DIARIST_DEBUG=1 to see the traceback and please report it."
        )
        return 1


def deprecated_main() -> int:
    emit_warning("agent-vault is deprecated in 2.x. Use diarist.")
    return main()


if __name__ == "__main__":
    raise SystemExit(main())
