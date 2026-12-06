"""Command-line behavior (ported from test_agent_sync.py, plus H2/M2 regressions)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import agent_vault.cli as cli_module
from agent_vault.cli import UsageError, _memory_content, build_parser, main, run
from agent_vault.storage import initialize
from agent_vault.validation import ValidationError
from tests.helpers import IS_WINDOWS, REPO, cli_env, run_cli


def test_cli_end_to_end_and_secure_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["init", str(tmp_path), "--name", "CLI Project"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "initialized"
    assert (
        main(
            [
                "record",
                "Keep the CLI JSON-only",
                "--kind",
                "constraint",
                "--tag",
                "interop",
                "--path",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["status"] == "recorded"
    content_file = tmp_path / "memory.txt"
    content_file.write_text("from file\nmultiline")
    assert main(["record", "--file", str(content_file), "--path", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["fetch", str(tmp_path), "--kind", "constraint"]) == 0
    state = json.loads(capsys.readouterr().out)
    assert state["project"]["name"] == "CLI Project"
    assert state["memories"][0]["content"] == "Keep the CLI JSON-only"


def test_cli_usage_and_operational_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["record", "--path", str(tmp_path)]) == 2
    assert "exactly one" in capsys.readouterr().err
    assert main(["fetch", str(tmp_path)]) == 1
    assert "not initialized" in capsys.readouterr().err
    # 1.0.0 accepted --limit 0 at parse time and failed later; an invalid
    # option value is malformed usage, so it now exits 2 before any work.
    assert main(["fetch", str(tmp_path), "--limit", "0"]) == 2
    assert "limit" in capsys.readouterr().err


def test_cli_subprocess_entry_points(tmp_path: Path) -> None:
    init = run_cli("init", str(tmp_path))
    assert init.returncode == 0
    fetch = run_cli("fetch", str(tmp_path))
    assert fetch.returncode == 0
    assert json.loads(fetch.stdout)["memories"] == []


def test_cli_stdin_and_file_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    initialize(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"stdin memory\nline two")))
    assert main(["record", "--stdin", "--path", str(tmp_path)]) == 0
    capsys.readouterr()
    missing = tmp_path / "missing.txt"
    assert main(["record", "--file", str(missing), "--path", str(tmp_path)]) == 1
    assert "regular file" in capsys.readouterr().err
    bad = tmp_path / "bad.txt"
    bad.write_bytes(bytes([0xFF]))
    assert main(["record", "--file", str(bad), "--path", str(tmp_path)]) == 1
    assert "UTF-8" in capsys.readouterr().err
    if not IS_WINDOWS:
        link = tmp_path / "link.txt"
        link.symlink_to(bad)
        assert main(["record", "--file", str(link), "--path", str(tmp_path)]) == 1
        assert "symlink" in capsys.readouterr().err


def test_cli_dispatches_lifecycle_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    assert main(["init", str(project)]) == 0
    capsys.readouterr()
    assert main(["status", str(project)]) == 0
    assert json.loads(capsys.readouterr().out)["initialized"] is True
    assert main(["verify", str(project)]) == 0
    capsys.readouterr()
    assert main(["migrate", str(project)]) == 0
    capsys.readouterr()
    assert main(["rotate-key", str(project)]) == 0
    capsys.readouterr()
    archive = tmp_path / "cli-backup.zip"
    assert main(["backup", str(archive), "--path", str(project)]) == 0
    capsys.readouterr()
    restored = tmp_path / "cli-restored"
    restored.mkdir()
    assert main(["restore", str(archive), "--path", str(restored)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "restored"


def test_cli_parser_and_input_size_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["record", "--unknown"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err
    initialize(tmp_path)
    oversized = tmp_path / "oversized.txt"
    oversized.write_text("x" * 1_048_577)
    assert main(["record", "--file", str(oversized), "--path", str(tmp_path)]) == 1
    assert "exceeds" in capsys.readouterr().err
    readable = tmp_path / "readable.txt"
    readable.write_text("content")
    with monkeypatch.context() as context:
        context.setattr(
            cli_module.os, "fdopen", lambda *a, **k: (_ for _ in ()).throw(OSError("denied"))
        )
        assert main(["record", "--file", str(readable), "--path", str(tmp_path)]) == 1
        assert "could not be read" in capsys.readouterr().err
    parser = build_parser()
    args = parser.parse_args(["record", "--stdin"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("x" * 1_048_577))
    with pytest.raises(ValidationError, match="stdin"):
        _memory_content(args)
    with pytest.raises(UsageError, match="unknown"):
        import argparse

        run(argparse.Namespace(command="unknown"))


def test_cli_module_entrypoint_version() -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO / "src")
    result = subprocess.run(
        [sys.executable, "-m", "agent_vault.cli", "--version"],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert "agent-vault" in result.stdout


# --- H2: input encoding and output safety ------------------------------------------


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX argv can carry undecodable bytes")
def test_undecodable_argument_is_rejected_before_anything_is_saved(tmp_path: Path) -> None:
    """H2: 1.0.0 saved the memory, crashed while printing it, and broke every later fetch."""
    assert run_cli("init", str(tmp_path)).returncode == 0
    env = cli_env({"PYTHONIOENCODING": "utf-8:strict"})
    result = subprocess.run(
        [
            sys.executable.encode(),
            b"-m",
            b"agent_vault",
            b"record",
            b"bad \xff byte",
            b"--path",
            os.fsencode(tmp_path),
        ],
        env=env,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert b"Traceback" not in result.stderr
    assert b"not valid Unicode" in result.stderr
    fetch = run_cli("fetch", str(tmp_path), env={"PYTHONIOENCODING": "utf-8:strict"})
    assert fetch.returncode == 0
    assert json.loads(fetch.stdout)["memories"] == []


def test_stdin_must_be_utf8(tmp_path: Path) -> None:
    assert run_cli("init", str(tmp_path)).returncode == 0
    result = run_cli("record", "--stdin", "--path", str(tmp_path), input_bytes=b"\xff\xfe broken")
    assert result.returncode == 1
    assert "UTF-8" in result.stderr and "Traceback" not in result.stderr


def test_legacy_memory_with_surrogates_is_readable(tmp_path: Path) -> None:
    """H2's way back: a memory 1.0.0 already stored prints as JSON escapes, and can be forgotten."""
    from tests.conftest import insert_raw_memory

    initialize(tmp_path)
    insert_raw_memory(
        tmp_path,
        "legacy-bad",
        {
            "id": "legacy-bad",
            "kind": "note",
            "content": "bad \udcff byte",
            "tags": [],
            "source": None,
            "sensitivity": "normal",
            "created_at": "2026-01-01T00:00:00Z",
        },
        kind_token="unused",
    )
    strict = {"PYTHONIOENCODING": "utf-8:strict"}
    fetch = run_cli("fetch", str(tmp_path), env=strict)
    assert fetch.returncode == 0, fetch.stderr
    assert "\\udcff" in fetch.stdout
    assert json.loads(fetch.stdout)["memories"][0]["content"] == "bad \udcff byte"
    forget = run_cli("forget", "legacy-bad", "--path", str(tmp_path), env=strict)
    assert forget.returncode == 0, forget.stderr
    assert json.loads(run_cli("fetch", str(tmp_path)).stdout)["memories"] == []


def test_output_is_utf8_whatever_the_console_encoding(tmp_path: Path) -> None:
    assert run_cli("init", str(tmp_path)).returncode == 0
    assert run_cli("record", "第一行 ✓ café", "--path", str(tmp_path)).returncode == 0
    for encoding in ("ascii", "cp1252", "latin-1"):
        fetch = run_cli("fetch", str(tmp_path), env={"PYTHONIOENCODING": f"{encoding}:strict"})
        assert fetch.returncode == 0, fetch.stderr
        assert json.loads(fetch.stdout)["memories"][0]["content"] == "第一行 ✓ café"


def test_terminal_control_and_bidi_characters_are_escaped_in_output(tmp_path: Path) -> None:
    """Content may carry bidi overrides; the JSON spells them as escapes, value unchanged."""
    assert run_cli("init", str(tmp_path)).returncode == 0
    tricky = "safe \u202eevil\u202c text \u2028 end"
    assert run_cli("record", tricky, "--path", str(tmp_path)).returncode == 0
    fetch = run_cli("fetch", str(tmp_path))
    assert "\u202e" not in fetch.stdout and "\\u202e" in fetch.stdout
    assert json.loads(fetch.stdout)["memories"][0]["content"] == tricky


@pytest.mark.skipif(IS_WINDOWS, reason="Windows file names cannot contain control characters")
def test_error_messages_escape_control_characters(tmp_path: Path) -> None:
    hostile = tmp_path / "evil\x1b[2Jname"
    hostile.mkdir()
    result = run_cli("fetch", str(hostile))
    assert result.returncode == 1
    assert "\x1b" not in result.stderr and "\\x1b" in result.stderr


# --- M2: no tracebacks ----------------------------------------------------------------


@pytest.mark.parametrize("option", ["--limit", "--offset"])
def test_huge_page_values_are_usage_errors_not_tracebacks(tmp_path: Path, option: str) -> None:
    assert run_cli("init", str(tmp_path)).returncode == 0
    result = run_cli("fetch", str(tmp_path), option, str(10**30))
    assert result.returncode == 2
    assert "Traceback" not in result.stderr and "OverflowError" not in result.stderr
    largest = run_cli("fetch", str(tmp_path), option, str(2**63 - 1))
    assert largest.returncode == 0, largest.stderr


def test_junk_rotation_journal_is_not_a_traceback(tmp_path: Path) -> None:
    assert run_cli("init", str(tmp_path)).returncode == 0
    journal = tmp_path / ".agentvault" / ".rotation-junk"
    journal.mkdir()
    (journal / "journal.json").write_text("[]")
    result = run_cli("fetch", str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "Traceback" not in result.stderr


def test_encrypted_archive_is_refused_without_traceback_or_leftovers(tmp_path: Path) -> None:
    import struct

    source = tmp_path / "source"
    source.mkdir()
    assert run_cli("init", str(source)).returncode == 0
    archive = tmp_path / "ok.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    data = bytearray(archive.read_bytes())
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        index = 0
        while (index := data.find(signature, index)) >= 0:
            flags = struct.unpack_from("<H", data, index + offset)[0]
            struct.pack_into("<H", data, index + offset, flags | 1)
            index += 4
    encrypted = tmp_path / "encrypted.zip"
    encrypted.write_bytes(bytes(data))
    target = tmp_path / "target"
    target.mkdir()
    result = run_cli("restore", str(encrypted), "--path", str(target))
    assert result.returncode == 1
    assert "Traceback" not in result.stderr and "encrypted" in result.stderr
    assert list(target.iterdir()) == []


def test_unexpected_exceptions_are_reported_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        cli_module, "status", lambda root: (_ for _ in ()).throw(ZeroDivisionError("boom"))
    )
    assert main(["status", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "internal error (ZeroDivisionError)" in err and "Traceback" not in err


def test_keyboard_interrupt_exits_130(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        cli_module, "status", lambda root: (_ for _ in ()).throw(KeyboardInterrupt())
    )
    assert main(["status", str(tmp_path)]) == 130
    assert "interrupted" in capsys.readouterr().err


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX pipes")
def test_broken_pipe_is_quiet(tmp_path: Path) -> None:
    assert run_cli("init", str(tmp_path)).returncode == 0
    for index in range(50):
        assert (
            run_cli("record", f"memory {index} " + "x" * 500, "--path", str(tmp_path)).returncode
            == 0
        )
    command = (
        f"{sys.executable} -m agent_vault fetch {tmp_path} --pretty | head -c 10 > /dev/null; "
        "exit ${PIPESTATUS[0]}"
    )
    result = subprocess.run(
        ["bash", "-c", command], env=cli_env(), capture_output=True, text=True, check=False
    )
    assert "Traceback" not in result.stderr
    assert "BrokenPipeError" not in result.stderr


def test_a_write_that_upgrades_a_1_0_0_vault_says_so(tmp_path: Path) -> None:
    from tests.helpers import copy_fixture

    root = copy_fixture("schema-1.1", tmp_path / "project")
    first = run_cli("record", "after upgrade", "--path", str(root))
    assert first.returncode == 0, first.stderr
    assert "upgraded this vault from the 1.0.0 format" in first.stderr
    assert "pre-migration-1.1-" in first.stderr
    second = run_cli("record", "again", "--path", str(root))
    assert second.returncode == 0 and "upgraded" not in second.stderr


# --- Directory names that are not valid project names ----------------------------


@pytest.mark.parametrize(
    ("directory", "expected"),
    [
        ("proj\x1b]0;title\x07x", "proj�]0;title�x"),
        ("p" * 230, "p" * 200),
        ("café — notes", "café — notes"),
    ],
    ids=["control-characters", "too-long", "plain-unicode"],
)
def test_init_in_any_directory_makes_a_vault_that_opens(
    tmp_path: Path, directory: str, expected: str
) -> None:
    """The default project name is derived from the directory, so it must always be valid."""
    root = tmp_path / directory
    try:
        root.mkdir()
    except OSError:
        pytest.skip("this file system does not allow that directory name")
    created = run_cli("init", str(root))
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["project"]["name"] == expected
    for args in (("record", "works", "--path", str(root)), ("status", str(root))):
        result = run_cli(*args)
        assert result.returncode == 0, result.stderr
    fetched = run_cli("fetch", str(root))
    assert fetched.returncode == 0, fetched.stderr
    assert "\x1b" not in fetched.stdout
    assert json.loads(fetched.stdout)["project"]["name"] == expected
    assert run_cli("verify", str(root)).returncode == 0


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux file systems allow such names")
def test_a_project_path_that_is_not_utf8_is_refused_cleanly(tmp_path: Path) -> None:
    root = Path(os.fsdecode(bytes(tmp_path) + b"/proj\xff"))
    root.mkdir()
    result = run_cli("init", str(root))
    assert result.returncode == 1
    assert "not valid UTF-8" in result.stderr
    assert "internal error" not in result.stderr
    assert not (root / ".agentvault").exists()


def test_a_stored_project_name_with_control_characters_still_opens(tmp_path: Path) -> None:
    """Agent-Vault 1.0.0 stored the directory name unchecked; such vaults must open."""
    from tests.conftest import sql

    root = tmp_path / "project"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    sql(root, "UPDATE project SET name = ? WHERE id = 1", ("old\x1b[2Jname",))
    result = run_cli("fetch", str(root))
    assert result.returncode == 0, result.stderr
    assert "\\u001b" in result.stdout and "\x1b" not in result.stdout


@pytest.mark.skipif(IS_WINDOWS, reason="Windows does not allow these characters in names")
def test_a_path_cannot_forge_a_second_error_line(tmp_path: Path) -> None:
    root = tmp_path / "proj\nagent-vault: error: forged\ttab"
    root.mkdir()
    result = run_cli("fetch", str(root))
    assert result.returncode == 1
    assert result.stderr.count("\n") == 1, result.stderr
    assert result.stderr.startswith("agent-vault: error: ")
    assert "\\x0a" in result.stderr and "\\x09" in result.stderr


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX shell quoting")
def test_the_suggested_repair_command_is_quoted(tmp_path: Path) -> None:
    import shlex

    root = tmp_path / "proj; touch PWNED; echo"
    root.mkdir()
    (root / ".agentvault.previous-1a2b3c").mkdir(mode=0o700)
    report = json.loads(run_cli("status", str(root)).stdout)
    assert shlex.split(report["repair"]) == ["agent-vault", "verify", "--repair", str(root)]
    refused = run_cli("init", str(root))
    assert refused.returncode == 1
    assert shlex.quote(str(root)) in refused.stderr


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (r"C:\work\proj", r'agent-vault verify --repair "C:\work\proj"'),
        (r"C:\work\my proj (1)", r'agent-vault verify --repair "C:\work\my proj (1)"'),
        ("C:\\", 'agent-vault verify --repair "C:\\\\"'),
        (r"C:\work\proj&calc", 'agent-vault verify --repair "<project path>"'),
        (r"C:\work\my proj $(Start-Process calc)", 'agent-vault verify --repair "<project path>"'),
        (r"C:\work\%PATH%", 'agent-vault verify --repair "<project path>"'),
    ],
)
def test_windows_commands_are_safe_in_cmd_and_powershell(path: str, expected: str) -> None:
    from agent_vault.output import windows_command

    assert windows_command(("agent-vault", "verify", "--repair", path)) == expected


@pytest.mark.parametrize("value", ["١٢", "1_0", "１"])
def test_page_numbers_take_ascii_digits_only(value: str) -> None:
    with pytest.raises(UsageError, match="must be an integer"):
        build_parser().parse_args(["fetch", "--limit", value])
