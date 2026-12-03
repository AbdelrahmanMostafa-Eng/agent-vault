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


def test_a_directory_swapped_for_a_junction_during_removal_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another account that can write the folder tries to redirect a cleanup.

    Right after "sub" has been checked, it is renamed and a junction to the
    victim's folder takes its place. Each directory is held open while it is
    emptied, so the rename fails, and a junction would be removed, not entered.
    """
    import _winapi

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "precious.txt").write_text("keep")
    planted = tmp_path / "planted"
    (planted / "sub").mkdir(parents=True)
    (planted / "sub" / "a.txt").write_text("x")
    (planted / "first.txt").write_text("y")
    swap = {"tried": False}

    def swap_once(path: object) -> None:
        if Path(str(path)).name != "sub" or swap["tried"]:
            return
        swap["tried"] = True
        try:
            os.rename(planted / "sub", planted / "moved")
            _winapi.CreateJunction(str(victim), str(planted / "sub"))
        except OSError:
            pass

    real_is_link, real_hold = fs.is_link, _winsec.hold_directory

    def checked(path: Path) -> bool:
        result = real_is_link(path)
        swap_once(path)
        return result

    def held(path: Path) -> int | None:
        handle = real_hold(path)
        swap_once(path)
        return handle

    monkeypatch.setattr(fs, "is_link", checked)
    monkeypatch.setattr(_winsec, "hold_directory", held)
    try:
        fs.remove_tree(planted)
    except OSError:
        pass
    assert swap["tried"]
    assert (victim / "precious.txt").read_text() == "keep"


def test_holding_reports_links_files_and_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import _winapi

    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    _winapi.CreateJunction(str(target), str(junction))
    (tmp_path / "file").write_bytes(b"")
    assert _winsec.hold_directory(junction) is None
    assert _winsec.hold_directory(tmp_path / "file") is None
    handle = _winsec.hold_directory(target)
    assert handle is not None
    with pytest.raises(PermissionError):
        os.rename(target, tmp_path / "renamed")  # held: no delete sharing
    _winsec.release_handle(handle)
    os.rename(target, tmp_path / "renamed")
    fs.remove_tree(junction)
    assert not os.path.lexists(junction) and (tmp_path / "renamed").is_dir()
    with pytest.raises(FileNotFoundError):
        _winsec.hold_directory(tmp_path / "missing")
    monkeypatch.setattr(
        _winsec,
        "_get_handle_information",  # type: ignore[attr-defined]
        lambda handle, information: False,
    )
    with pytest.raises(OSError):
        _winsec.hold_directory(tmp_path / "renamed")
