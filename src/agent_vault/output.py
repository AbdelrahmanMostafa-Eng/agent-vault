"""Terminal-safe output.

* JSON goes to standard output as UTF-8 bytes regardless of the console code
  page or ``PYTHONIOENCODING``, so non-ASCII content never fails to print.
* Characters that terminals act on (C1 controls such as U+009B CSI, bidi
  overrides and isolates, line/paragraph separators) and lone surrogates kept
  from 1.0.0 data are written as JSON ``\\uXXXX`` escapes. The JSON value is
  unchanged; only its spelling is safer to display.
* Error messages on standard error get the same treatment, using ``\\x``/``\\u``
  escapes, because they can echo paths or identifiers.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from typing import Any, TextIO

_UNSAFE_IN_JSON = re.compile(
    "[\u0080-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)
# Messages are one line each: newlines and tabs are escaped too, so a path
# that contains one cannot start a forged second message.
_UNSAFE_IN_TEXT = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)


def render_json(value: Any, *, pretty: bool = False) -> str:
    text = json.dumps(value, indent=2 if pretty else None, ensure_ascii=False)
    return _UNSAFE_IN_JSON.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def _escape_text(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def safe_text(text: str) -> str:
    return _UNSAFE_IN_TEXT.sub(_escape_text, text)


# Characters that mean nothing to cmd.exe or PowerShell inside double quotes.
_WINDOWS_QUOTABLE = re.compile(r"[\w .:\\/()\[\]{}+,;=@#~'-]+")
_WINDOWS_WORD = re.compile(r"[A-Za-z0-9_.-]+")


def shell_command(*arguments: str) -> str:
    """A command line a person or an agent can paste safely, whatever the paths contain."""
    if sys.platform == "win32":  # pragma: windows-only
        return windows_command(arguments)
    return shlex.join(arguments)  # pragma: posix-only


def windows_command(arguments: tuple[str, ...]) -> str:
    """Quote for both cmd.exe and PowerShell, or leave a path out.

    No quoting is safe in both shells for ``%``, ``$``, backticks, ``^``,
    ``!`` or ``"``, so an argument with any character outside a plain set is
    replaced by a placeholder instead of being printed into the command.
    """
    words = []
    for argument in arguments:
        if _WINDOWS_WORD.fullmatch(argument):
            words.append(argument)
        elif _WINDOWS_QUOTABLE.fullmatch(argument):
            words.append('"' + argument + ("\\" if argument.endswith("\\") else "") + '"')
        else:
            words.append('"<project path>"')
    return " ".join(words)


def _write(stream: TextIO, text: str) -> None:
    data = text.encode("utf-8")
    buffer = getattr(stream, "buffer", None)
    stream.flush()
    if buffer is not None:
        buffer.write(data)
        buffer.flush()
    else:
        stream.write(data.decode("utf-8"))
        stream.flush()


def emit_json(value: Any, *, pretty: bool = False) -> None:
    _write(sys.stdout, render_json(value, pretty=pretty) + "\n")


def emit_error(message: str) -> None:
    _write(sys.stderr, f"agent-vault: error: {safe_text(message)}\n")


def emit_warning(message: str) -> None:
    _write(sys.stderr, f"agent-vault: warning: {safe_text(message)}\n")
