"""Validation and path-safety primitives shared by the CLI and storage layer."""

from __future__ import annotations

import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .errors import ValidationError
from .fs import is_link
from .models import MEMORY_KINDS, SENSITIVITY_LEVELS, Memory

__all__ = [
    "MAX_CONTENT_LENGTH",
    "MAX_PAGE_VALUE",
    "ValidationError",
    "canonical_sort_key",
    "normalize_root",
    "reject_symlink",
    "validate_archive_path",
    "validate_content",
    "validate_limit",
    "validate_memory",
    "validate_memory_dict",
    "validate_memory_id",
    "validate_offset",
    "validate_project_name",
    "validate_source",
    "validate_tags",
    "validate_timestamp",
]

MAX_PROJECT_NAME = 200
MAX_CONTENT_LENGTH = 1_048_576
MAX_TAGS = 32
MAX_TAG_LENGTH = 64
MAX_SOURCE_LENGTH = 512
MAX_MEMORY_ID_LENGTH = 128
MAX_PAGE_VALUE = 2**63 - 1

# C0 controls (and DEL) are refused everywhere; multiline content may keep tab,
# newline and carriage return. C1 controls (U+0080-U+009F) are refused because
# terminals interpret some of them (for example U+009B, CSI) as escape sequences.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTENT_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Lone surrogates come from undecodable bytes (Python's surrogateescape) and
# cannot be encoded as UTF-8; storing them makes later output fail.
_SURROGATES = re.compile("[\ud800-\udfff]")
# Values stored by 1.0.0 may contain C1 controls or lone surrogates; they are
# still readable (output escapes them) but new input is refused.
_LEGACY_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_LEGACY_CONTENT_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def _text(
    value: object,
    field: str,
    *,
    max_length: int,
    required: bool = True,
    multiline: bool = False,
    stored: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text")
    if stored:
        control_chars = _LEGACY_CONTENT_CONTROL_CHARS if multiline else _LEGACY_CONTROL_CHARS
    else:
        if _SURROGATES.search(value):
            raise ValidationError(
                f"{field} is not valid Unicode text (it contains lone surrogate code points, "
                "usually from bytes that are not UTF-8); check the input encoding"
            )
        control_chars = _CONTENT_CONTROL_CHARS if multiline else _CONTROL_CHARS
    if control_chars.search(value):
        raise ValidationError(f"{field} contains unsupported control characters")
    if required and not value.strip():
        raise ValidationError(f"{field} must not be empty")
    if len(value) > max_length:
        raise ValidationError(f"{field} exceeds the maximum length of {max_length} characters")
    return value


def validate_project_name(name: str | None, *, stored: bool = False) -> str | None:
    if name is None:
        return None
    return _text(name, "project name", max_length=MAX_PROJECT_NAME, stored=stored).strip()


def default_project_name(directory_name: str) -> str:
    """A project name derived from a directory name that validation always accepts.

    Directory names may hold control characters, undecodable bytes or more
    than the name limit; those characters become U+FFFD and the name is cut
    to the limit, so ``init`` never creates a vault it cannot read back.
    """
    cleaned = _CONTROL_CHARS.sub("\ufffd", _SURROGATES.sub("\ufffd", directory_name))
    return cleaned[:MAX_PROJECT_NAME].strip() or "untitled-project"


def stored_project_name(value: object) -> str:
    """Accept any non-empty stored name: Agent-Vault 1.0.0 stored directory names unchecked.

    Output escapes every character a terminal would act on, so reading such a
    name is safe; only new names are held to the input rules.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("project name must be non-empty text")
    return value


def validate_content(content: str, *, stored: bool = False) -> str:
    return _text(content, "content", max_length=MAX_CONTENT_LENGTH, multiline=True, stored=stored)


def validate_source(source: str | None, *, stored: bool = False) -> str | None:
    if source is None:
        return None
    return _text(source, "source", max_length=MAX_SOURCE_LENGTH, stored=stored).strip()


def validate_tags(tags: tuple[str, ...] | list[str], *, stored: bool = False) -> tuple[str, ...]:
    if not isinstance(tags, (tuple, list)):
        raise ValidationError("tags must be a list of text values")
    if len(tags) > MAX_TAGS:
        raise ValidationError(f"tags cannot contain more than {MAX_TAGS} values")
    result: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        normalized = _text(tag, "tag", max_length=MAX_TAG_LENGTH, stored=stored).strip().lower()
        if normalized not in seen:
            result.append(normalized)
            seen.add(normalized)
    return tuple(result)


def validate_memory_id(value: object) -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
        raise ValidationError("memory id contains unsupported characters")
    return value


_FRACTION_AND_OFFSET = r"(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}(?::?\d{2})?)?"
# re.ASCII: \d must mean 0-9 only, not every script's digits.
_ISO_TIMESTAMPS = (
    # Extended form, as Agent-Vault writes it: 2026-08-20T09:00:00Z
    re.compile(
        r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})" + _FRACTION_AND_OFFSET, re.ASCII
    ),
    # Basic form: 20260820T090000Z
    re.compile(r"(\d{4})(\d{2})(\d{2})[Tt](\d{2})(\d{2})(\d{2})" + _FRACTION_AND_OFFSET, re.ASCII),
)


def parse_timestamp(value: str, *, stored: bool = False) -> datetime:
    """Parse an ISO-8601 timestamp the same way on every supported Python.

    ``datetime.fromisoformat`` accepts more forms on Python 3.11+ than on 3.10
    (week dates, one-digit fractions, ...), so the extended and basic forms are
    parsed here and new values must use one of them. Only ``stored`` values,
    which an earlier release may have accepted, fall back to ``fromisoformat``.
    """
    text = value.strip()
    match = next((found for pattern in _ISO_TIMESTAMPS if (found := pattern.fullmatch(text))), None)
    if match is None:
        if not stored:
            raise ValueError("unsupported timestamp form")
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    year, month, day, hour, minute, second, fraction, offset = match.groups()
    microsecond = int((fraction or "0")[:6].ljust(6, "0"))
    zone = None
    if offset is not None:
        if offset in {"Z", "z"}:
            zone = timezone.utc
        else:
            sign = 1 if offset[0] == "+" else -1
            digits = offset[1:].replace(":", "")
            hours, minutes = int(digits[:2]), int(digits[2:] or "0")
            if hours > 23 or minutes > 59:
                raise ValueError("invalid UTC offset")
            zone = timezone(sign * timedelta(hours=hours, minutes=minutes))
    return datetime(
        int(year), int(month), int(day), int(hour), int(minute), int(second), microsecond, zone
    )


def validate_timestamp(value: str, field: str = "timestamp", *, stored: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = parse_timestamp(value, stored=stored)
    except ValueError as exc:
        raise ValidationError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValidationError(f"{field} must include a timezone")
    return value.strip()


def canonical_sort_key(value: str) -> str:
    """Return a fixed-width UTC timestamp that sorts chronologically as text.

    ``created_at`` values may carry any UTC offset or fractional precision;
    comparing them as strings (as 1.0.0 did) orders ``+02:00`` and ``Z`` values
    incorrectly. Schema 2.0 orders by this key instead.
    """
    validate_timestamp(value, "memory created_at", stored=True)
    parsed = parse_timestamp(value, stored=True)
    try:
        moment = parsed.astimezone(timezone.utc)
    except OverflowError:
        # Within a day of year 1 or year 9999, the UTC equivalent is outside
        # what datetime can hold; such a value sorts at that end of the range.
        moment = (datetime.max if parsed.year == datetime.max.year else datetime.min).replace(
            tzinfo=timezone.utc
        )
    # Formatted by hand: strftime("%Y") does not zero-pad years before 1000 on
    # every platform, and the key must have one width to sort as text.
    return (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:"
        f"{moment.minute:02d}:{moment.second:02d}.{moment.microsecond:06d}Z"
    )


def validate_memory(memory: Memory, *, stored: bool = False) -> Memory:
    if not isinstance(memory, Memory):
        raise ValidationError("memory must be a Memory object")
    validate_memory_id(memory.id)
    if memory.kind not in MEMORY_KINDS:
        raise ValidationError(f"kind must be one of: {', '.join(MEMORY_KINDS)}")
    if memory.sensitivity not in SENSITIVITY_LEVELS:
        raise ValidationError(f"sensitivity must be one of: {', '.join(SENSITIVITY_LEVELS)}")
    validate_timestamp(memory.created_at, "memory created_at", stored=stored)
    return Memory(
        id=memory.id,
        kind=memory.kind,
        content=validate_content(memory.content, stored=stored),
        tags=validate_tags(memory.tags, stored=stored),
        source=validate_source(memory.source, stored=stored),
        sensitivity=memory.sensitivity,
        created_at=memory.created_at,
    )


def validate_memory_dict(data: object, *, stored: bool = False) -> Memory:
    if not isinstance(data, dict):
        raise ValidationError("memory payload must be a JSON object")
    tags = data.get("tags", [])
    if not isinstance(tags, list):
        raise ValidationError("tags must be a list of text values")
    try:
        memory = Memory(
            id=data["id"],
            kind=data["kind"],
            content=data["content"],
            tags=tuple(tags),
            source=data.get("source"),
            sensitivity=data.get("sensitivity", "normal"),
            created_at=data["created_at"],
        )
    except (KeyError, TypeError) as exc:
        raise ValidationError("memory payload is missing required fields") from exc
    return validate_memory(memory, stored=stored)


def _validate_page_value(value: object, field: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer")
    if value < minimum:
        raise ValidationError(
            "limit must be greater than zero" if field == "limit" else "offset must not be negative"
        )
    if value > MAX_PAGE_VALUE:
        raise ValidationError(f"{field} must not exceed {MAX_PAGE_VALUE}")
    return value


def validate_limit(value: int | None) -> int | None:
    return None if value is None else _validate_page_value(value, "limit", 1)


def validate_offset(value: int) -> int:
    return _validate_page_value(value, "offset", 0)


def trusted_link(path: Path) -> bool:
    """Whether a symlink in a path's ancestry may be followed.

    A link owned by the current user or by root is part of the user's or the
    system's own layout (for example ``/tmp`` -> ``/private/tmp`` on macOS). A
    link owned by any other account could redirect writes, so it is refused.
    Windows is not checked (the security model says so): reading a link's own
    owner there needs the reparse point opened without following it.
    """
    if sys.platform == "win32":  # pragma: windows-only
        return True
    try:  # pragma: posix-only
        owner = os.lstat(path).st_uid
    except OSError:  # pragma: posix-only
        return False
    return owner in {0, os.geteuid()}  # pragma: posix-only


def _reject_untrusted_ancestors(candidate: Path, message: str) -> None:
    if sys.platform == "win32":  # pragma: windows-only
        return  # Windows does not check parent directories (see the security model).
    _walk_ancestors(candidate, message)  # pragma: posix-only


def _walk_ancestors(candidate: Path, message: str) -> None:  # pragma: posix-only
    """Walk the parent directories as the system will, checking every link on the way.

    ``..`` is not collapsed first (``link/../x`` passes through ``link``), and
    a link's target is walked too, so an untrusted link cannot hide behind a
    trusted one.
    """
    absolute = candidate if candidate.is_absolute() else Path.cwd() / candidate
    remaining = list(absolute.parts[1:-1])
    current = Path(absolute.anchor)
    hops = 0
    while remaining:
        part = remaining.pop(0)
        if part == "..":
            current = current.parent
            continue
        step = current / part
        try:
            linked = is_link(step)
            target = Path(os.readlink(step)) if linked else None
        except OSError as exc:
            raise ValidationError(message) from exc
        if target is None:
            current = step
            continue
        hops += 1
        if not trusted_link(step) or hops > _MAX_LINK_HOPS:
            raise ValidationError(message)
        if target.is_absolute():
            current = Path(target.anchor)
            remaining = list(target.parts[1:]) + remaining
        else:
            remaining = list(target.parts) + remaining


_MAX_LINK_HOPS = 40


def normalize_root(value: Path, *, must_exist: bool = True) -> Path:
    """Resolve a project path, refusing symlinked roots and untrusted parents."""
    candidate = Path(value).expanduser()
    try:
        linked = is_link(candidate)
    except OSError as exc:
        raise ValidationError("unable to inspect the project path") from exc
    if linked:
        raise ValidationError("project path must not be a symlink")
    _reject_untrusted_ancestors(
        candidate,
        "project path has a parent directory that is a symlink owned by another user",
    )
    try:
        root = candidate.resolve(strict=must_exist)
    except OSError as exc:
        raise ValidationError("project path cannot be resolved") from exc
    if _SURROGATES.search(str(root)):
        raise ValidationError(
            "project path is not valid UTF-8 (a directory name contains bytes that cannot be "
            "stored as text); rename the directory"
        )
    if must_exist and not root.is_dir():
        raise ValidationError("project path must be an existing directory")
    if not must_exist:
        parent = root.parent
        if not parent.is_dir():
            raise ValidationError("restore parent directory must be safe and existing")
    return root


def reject_symlink(path: Path, label: str) -> None:
    try:
        if is_link(path):
            raise ValidationError(f"{label} must not be a symlink")
    except OSError as exc:
        raise ValidationError(f"unable to inspect {label}") from exc


def validate_archive_path(path: Path) -> Path:
    """Resolve a backup archive path; the archive itself must not be a link."""
    candidate = Path(path).expanduser()
    reject_symlink(candidate, "archive path")
    _reject_untrusted_ancestors(
        candidate, "archive parent directory must not be a symlink owned by another user"
    )
    try:
        info = os.lstat(candidate)
    except FileNotFoundError:
        info = None
    except OSError as exc:
        raise ValidationError("unable to inspect archive path") from exc
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise ValidationError("archive path must be a regular file")
    return candidate.resolve()
