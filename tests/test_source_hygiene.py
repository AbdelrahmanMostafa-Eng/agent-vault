"""Source files must not contain invisible or bidirectional control characters.

Such characters can make code read differently from how it runs ("Trojan
Source"); escapes such as \\u202e are used instead.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".mjs", ".js", ".css", ".html", ".svg"}
SKIP = {".git", "node_modules", "fixtures", "__pycache__", ".hypothesis", "dist", ".venv"}


def test_no_invisible_or_bidi_control_characters_in_sources() -> None:
    problems = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in SUFFIXES:
            continue
        if any(part in SKIP for part in path.relative_to(ROOT).parts):
            continue
        text = path.read_text("utf-8")
        for index, character in enumerate(text):
            if character in "\t\n\r":
                continue
            category = unicodedata.category(character)
            if category in {"Cf", "Zl", "Zp", "Cc"} or 0x80 <= ord(character) <= 0x9F:
                line = text.count("\n", 0, index) + 1
                problems.append(f"{path.relative_to(ROOT)}:{line}: U+{ord(character):04X}")
    assert not problems, problems
