"""One archive contract for backup and restore (C5), streaming, and old archives."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import diarist.archive as archive_module
from diarist.archive import MAX_MEMBER_BYTES, check_member, verify_archive
from diarist.errors import LifecycleError
from diarist.lifecycle import backup, restore
from diarist.storage import add_memory, fetch_state, repository_dir
from tests.conftest import make_memory
from tests.helpers import IS_WINDOWS, cli_env, copy_fixture, fixture_archive, fixture_info, run_cli


def test_member_limits_are_one_function_for_both_sides() -> None:
    database = MAX_MEMBER_BYTES["context.db"]
    check_member("context.db", database, database, zipfile.ZIP_STORED)
    with pytest.raises(LifecycleError, match="larger than the supported"):
        check_member("context.db", database + 1, database + 1, zipfile.ZIP_STORED)
    with pytest.raises(LifecycleError, match="larger than the supported"):
        check_member("context.key", 2048, 2048, zipfile.ZIP_STORED)
    with pytest.raises(LifecycleError, match="compression"):
        check_member("context.db", 10, 10, zipfile.ZIP_LZMA)
    with pytest.raises(LifecycleError, match="unsafe member"):
        check_member("context.db", 10, 0, zipfile.ZIP_STORED)
    with pytest.raises(LifecycleError, match="compression ratio"):
        check_member("context.db", 1001, 1, zipfile.ZIP_DEFLATED)
    with pytest.raises(LifecycleError, match="unexpected"):
        check_member("other", 1, 1, zipfile.ZIP_STORED)
    # 1.0.0 allowed members up to 100 MiB on restore but wrote any size.
    assert database >= 4 * 1024**3


def test_backup_refuses_a_database_that_restore_would_refuse(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C5: never publish an archive the reader would reject."""
    add_memory(project, make_memory(content="x" * 50_000))
    monkeypatch.setitem(MAX_MEMBER_BYTES, "context.db", 16 * 1024)
    archive = tmp_path / "too-big.zip"
    with pytest.raises(LifecycleError, match="larger than the supported"):
        backup(project, archive)
    assert not archive.exists()
    assert not [path for path in tmp_path.iterdir() if path.name.startswith(".too-big")]


def test_writer_falls_back_to_stored_members_when_compression_ratio_would_be_refused(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_memory(project, make_memory(content="y" * 20_000))
    monkeypatch.setattr(archive_module, "MAX_COMPRESSION_RATIO", 2)
    archive = tmp_path / "stored.zip"
    backup(project, archive)
    with zipfile.ZipFile(archive) as bundle:
        assert bundle.getinfo("context.db").compress_type == zipfile.ZIP_STORED
    restored = tmp_path / "restored"
    restore(restored, archive)
    assert fetch_state(restored).memories[0].content == "y" * 20_000


def test_published_archives_pass_the_restore_checks(project: Path, tmp_path: Path) -> None:
    add_memory(project, make_memory())
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    manifest = verify_archive(archive)
    assert manifest["version"] == "2" and manifest["memory_count"] == 1
    assert manifest["database_size"] > 0 and len(manifest["key_id"]) == 32


def test_restore_streams_members_instead_of_reading_them_whole(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_memory(project, make_memory())
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    real_read = zipfile.ZipFile.read

    def guarded_read(self: zipfile.ZipFile, name: object, pwd: object = None) -> bytes:
        member = name if isinstance(name, str) else name.filename  # type: ignore[attr-defined]
        assert member == "manifest.json", f"{member} must be streamed, not read whole"
        return real_read(self, name, pwd)  # type: ignore[arg-type]

    monkeypatch.setattr(zipfile.ZipFile, "read", guarded_read)
    restore(tmp_path / "restored", archive)


def test_format_1_archive_from_1_0_0_restores_and_is_migrated(tmp_path: Path) -> None:
    """Archives written by 1.0.0 stay restorable."""
    archive = fixture_archive("backup-v1", tmp_path / "from-1.0.0.zip")
    target = tmp_path / "restored"
    result = run_cli("restore", str(archive), "--path", str(target))
    assert result.returncode == 0, result.stderr
    fetched = json.loads(run_cli("fetch", str(target)).stdout)
    expected = fixture_info("backup-v1")["fetch"]
    assert fetched["memories"] == expected["memories"]
    assert fetched["project"]["project_id"] == expected["project"]["project_id"]
    assert fetched["project"]["root_path"] == str(target.resolve())
    status = json.loads(run_cli("status", str(target)).stdout)
    assert status["schema_version"] == "2.0"


def test_restore_into_a_new_directory_records_the_new_path(tmp_path: Path) -> None:
    """M5: 1.0.0 kept reporting the source project's path after a restore."""
    source = copy_fixture("schema-1.1", tmp_path / "source")
    archive = tmp_path / "vault.zip"
    assert run_cli("backup", str(archive), "--path", str(source)).returncode == 0
    target = tmp_path / "elsewhere"
    target.mkdir()
    assert run_cli("restore", str(archive), "--path", str(target)).returncode == 0
    project = json.loads(run_cli("fetch", str(target)).stdout)["project"]
    assert project["root_path"] == str(target.resolve())


@pytest.mark.slow
@pytest.mark.skipif(IS_WINDOWS, reason="RSS measurement uses the POSIX resource module")
def test_a_backup_larger_than_100_mib_round_trips(tmp_path: Path) -> None:
    """C5: 1.0.0 wrote a 125 MB backup and then refused to restore it."""
    import resource

    root = tmp_path / "large"
    root.mkdir()
    assert run_cli("init", str(root)).returncode == 0
    content = tmp_path / "memory.txt"
    block = os.urandom(400_000).hex()  # 800 KB of incompressible text
    content.write_text(block)
    for _ in range(120):
        result = run_cli("record", "--file", str(content), "--path", str(root))
        assert result.returncode == 0, result.stderr
    database = repository_dir(root) / "context.db"
    assert database.stat().st_size > 100 * 1024 * 1024
    archive = tmp_path / "large.zip"
    assert run_cli("backup", str(archive), "--path", str(root)).returncode == 0
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    target = tmp_path / "restored"
    restored = subprocess.run(
        [sys.executable, "-m", "diarist", "restore", str(archive), "--path", str(target)],
        env=cli_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert restored.returncode == 0, restored.stderr
    assert json.loads(restored.stdout)["memory_count"] == 120
    peak_kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if (
        sys.platform != "darwin"
        and os.environ.get("DIARIST_TEST_SRC", os.environ.get("AGENT_VAULT_TEST_SRC")) is None
    ):
        assert max(peak_kib, before) < 160 * 1024, f"restore peaked at {peak_kib} KiB"


def test_ctrl_c_while_a_member_is_opened_stays_an_interrupt(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl+C at the instant zipfile opens a member must surface as an interrupt.

    Without protection the archive object can no longer be closed: the
    interrupt becomes a ValueError and Python prints tracebacks at exit.
    """
    import gc
    import signal
    import zipfile

    from diarist.lifecycle import backup

    real_open = zipfile.ZipFile.open

    def open_then_interrupt(self: zipfile.ZipFile, name: object, mode: str = "r", **kw: object):  # type: ignore[no-untyped-def]
        member = real_open(self, name, mode, **kw)  # type: ignore[arg-type]
        if mode == "w" and getattr(name, "filename", name) == "context.db":
            signal.raise_signal(signal.SIGINT)
        return member

    monkeypatch.setattr(zipfile.ZipFile, "open", open_then_interrupt)
    destination = tmp_path / "out" / "vault.zip"
    with pytest.raises(KeyboardInterrupt):
        backup(project, destination)
    gc.collect()  # an unclosable archive object would complain here
    assert not destination.exists()
    assert not [entry for entry in destination.parent.iterdir() if entry.suffix == ".tmp"]


@pytest.mark.parametrize("entries", [4, 70_000], ids=["one-extra", "zip64-directory"])
def test_restore_refuses_a_large_directory_before_parsing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entries: int
) -> None:
    """zipfile holds every directory entry in memory; the count is checked first."""
    import zipfile

    import diarist.lifecycle as lifecycle_module
    from diarist.errors import LifecycleError
    from diarist.lifecycle import restore

    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for index in range(entries):
            bundle.writestr(f"m{index}", b"")

    class NeverParsed:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("the whole central directory was parsed")

    monkeypatch.setattr(lifecycle_module.zipfile, "ZipFile", NeverParsed)
    with pytest.raises(LifecycleError, match="unexpected, duplicate, or missing files"):
        restore(tmp_path / "target", archive)
    assert not (tmp_path / "target" / ".diarist").exists()


def test_a_zip64_record_cannot_hide_a_large_directory_behind_a_small_classic_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """zipfile uses a ZIP64 end record whenever its locator is present, whatever the
    classic record says; the check must read the same record."""
    import struct

    import diarist.lifecycle as lifecycle_module
    from diarist.errors import LifecycleError
    from diarist.lifecycle import restore

    body = b"\0" * 4096
    zip64_at = len(body)
    zip64 = struct.pack(
        "<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, 3_000_000, 3_000_000, 200_000_000, 0
    )
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, zip64_at, 1)
    classic = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 3, 3, 200, 0, 0)
    archive = tmp_path / "crafted.zip"
    archive.write_bytes(body + zip64 + locator + classic)

    class NeverParsed:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("the whole central directory was parsed")

    monkeypatch.setattr(lifecycle_module.zipfile, "ZipFile", NeverParsed)
    with pytest.raises(LifecycleError):
        restore(tmp_path / "target", archive)
    assert not (tmp_path / "target" / ".diarist").exists()
