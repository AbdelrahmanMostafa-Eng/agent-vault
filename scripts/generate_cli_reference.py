"""Generate docs/cli-reference.md from the real argument parser.

    python scripts/generate_cli_reference.py          # rewrite the file
    python scripts/generate_cli_reference.py --check  # fail if it is stale

The website renders the same file, so the reference cannot drift from the CLI.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent_vault import __version__
from agent_vault.cli import build_parser

TARGET = Path(__file__).resolve().parents[1] / "docs" / "cli-reference.md"

FOOTER = Path(__file__).with_name("cli-reference-footer.md")


def _usage(parser: argparse.ArgumentParser) -> str:
    return " ".join(parser.format_usage().split())[len("usage: ") :]


def _row(action: argparse.Action) -> str | None:
    if isinstance(action, argparse._HelpAction):
        return None
    if action.option_strings:
        names = ", ".join(f"`{name}`" for name in action.option_strings)
        if action.nargs != 0:
            names += f" `{action.metavar or action.dest.upper()}`"
    else:
        names = f"`{action.dest.upper()}`" + (" (optional)" if action.nargs == "?" else "")
    details = (action.help or "").strip()
    if action.choices:
        details += " One of " + ", ".join(f"`{choice}`" for choice in action.choices) + "."
    if (
        action.option_strings
        and action.default not in (None, False, [], argparse.SUPPRESS, ".")
        and "default" not in details
    ):
        details += f" Default: `{action.default}`."
    return f"| {names} | {details.strip()} |"


def render() -> str:
    parser = build_parser()
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    helps = {choice.dest: choice.help for choice in subparsers._choices_actions}
    lines = [
        "# CLI reference",
        "",
        f"Generated from the argument parser of agent-vault {__version__} by",
        "`scripts/generate_cli_reference.py`. Do not edit by hand.",
        "",
        "```text",
        _usage(parser),
        "```",
        "",
        "Every command that takes `PATH` (or `--path`) works on the vault in",
        "`PATH/.agentvault`; the default is the current directory.",
        "",
    ]
    for name, command in subparsers.choices.items():
        lines += [
            f"## `{name}`",
            "",
            f"{helps.get(name, '')}.",
            "",
            "```text",
            _usage(command),
            "```",
            "",
        ]
        rows = [row for action in command._actions if (row := _row(action))]
        if rows:
            lines += ["| Argument | Meaning |", "| --- | --- |", *rows, ""]
    lines.append(FOOTER.read_text("utf-8"))
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = render()
    if args.check:
        if TARGET.read_text("utf-8") != content:
            print(f"{TARGET} is stale; run scripts/generate_cli_reference.py", file=sys.stderr)
            return 1
        return 0
    TARGET.write_text(content, "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
