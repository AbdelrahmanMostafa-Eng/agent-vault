"""Windows: private files and directories are private from the moment they exist.

Restricting a file after creating it leaves a window in which another account
can open a handle, and Windows checks access only when a handle is opened. So
these tests switch off the after-the-fact restriction and check that creation
alone produces an owner-only access list, even in a folder everyone can read.
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from agent_vault import _winsec, fs
from tests.helpers import IS_WINDOWS

pytestmark = pytest.mark.skipif(not IS_WINDOWS, reason="Windows access-control lists")

EVERYONE_FULL_CONTROL = "D:(A;OICI;FA;;;WD)(A;OICI;FA;;;OW)"


@pytest.fixture
def shared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "shared"
    folder.mkdir()
    _winsec._apply(folder, EVERYONE_FULL_CONTROL)  # type: ignore[attr-defined]
    probe = folder / "probe"
    probe.write_bytes(b"")
    assert _winsec.dacl_problem(_winsec.read_dacl(probe)) is not None  # the folder is shared
    monkeypatch.setattr(_winsec, "protect_file", lambda path: None)
    monkeypatch.setattr(_winsec, "protect_directory", lambda path: None)
    return folder


def _private(path: Path) -> bool:
    return _winsec.dacl_problem(_winsec.read_dacl(path)) is None


def test_new_files_are_owner_only_at_creation(shared: Path) -> None:
    fs.write_new_file(shared / "secret.key", b"key material")
    assert _private(shared / "secret.key")


def test_new_directories_are_owner_only_at_creation(shared: Path) -> None:
    fs.make_private_dir(shared / "private")
    assert _private(shared / "private")
    (shared / "private" / "inside").write_bytes(b"")
    assert _private(shared / "private" / "inside")


def test_backup_archives_are_owner_only_at_creation(shared: Path, tmp_path: Path) -> None:
    from agent_vault.lifecycle import backup
    from agent_vault.storage import initialize

    project = tmp_path / "project"
    project.mkdir()
    initialize(project)
    destination = shared / "vault.zip"
    backup(project, destination)
    assert _private(destination)
    with zipfile.ZipFile(destination) as bundle:
        assert "context.key" in bundle.namelist()
    assert not [entry for entry in shared.iterdir() if ".snapshot-" in entry.name]


def test_creation_refuses_existing_paths(tmp_path: Path) -> None:
    (tmp_path / "file").write_bytes(b"")
    with pytest.raises(FileExistsError):
        _winsec.create_private_file(tmp_path / "file")
    with pytest.raises(FileExistsError):
        _winsec.create_private_directory(tmp_path)


def test_a_descriptor_failure_closes_the_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import msvcrt

    def refuse(handle: int, flags: int) -> int:
        raise OSError("no descriptor")

    monkeypatch.setattr(msvcrt, "open_osfhandle", refuse)
    target = tmp_path / "new"
    with pytest.raises(OSError, match="no descriptor"):
        _winsec.create_private_file(target)
    os.unlink(target)  # the handle was closed: an unshared open handle would block this


def test_access_list_failures_raise(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(OSError):
        with _winsec._attributes("not a security descriptor"):  # type: ignore[attr-defined]
            pass
    with pytest.raises(OSError):
        _winsec._apply(tmp_path, "not a security descriptor")  # type: ignore[attr-defined]
    with pytest.raises(OSError):
        _winsec.protect_file(missing)
    with pytest.raises(OSError):
        _winsec.read_dacl(missing)
