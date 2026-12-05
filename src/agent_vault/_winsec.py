"""Owner-only access control for Windows files and directories.

POSIX permission bits do not exist on Windows. Agent-Vault instead replaces the
discretionary access-control list (DACL) of every vault file and directory with
a *protected* list that grants full control to the object's owner only, using
the well-known ``OWNER RIGHTS`` SID (``OW`` in SDDL). Protection stops
inheritance from the parent folder, so a project under a shared folder does not
pass broad read access down to the key.

Files and directories that must be private are *created* with that list
(``CreateFileW``/``CreateDirectoryW`` with a security descriptor), not created
and then restricted: a handle opened in between would keep its access after
the list changed.

What this cannot do: administrators can take ownership of any file, and backup
software running as SYSTEM with backup privileges can read files regardless of
their DACL. Those limits are documented in the security model.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

FILE_SDDL = "D:P(A;;FA;;;OW)"
DIRECTORY_SDDL = "D:P(A;OICI;FA;;;OW)"

_ACE = re.compile(r"\(([^()]*)\)")


def dacl_problem(sddl: str) -> str | None:
    """Return why a DACL (as SDDL) grants access beyond the owner, or ``None``."""
    if not sddl.startswith("D:") or "NO_ACCESS_CONTROL" in sddl:
        return "the access-control list allows everyone"
    for ace in _ACE.findall(sddl):
        parts = ace.split(";")
        if len(parts) < 6:
            return "the access-control list cannot be interpreted"
        ace_type, trustee = parts[0], parts[5]
        if ace_type in {"D", "OD"}:
            continue
        if trustee != "OW":
            return "the access-control list grants access to other accounts"
    return None


if sys.platform == "win32":  # pragma: windows-only
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _DACL_SECURITY_INFORMATION = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    _SDDL_REVISION_1 = 1

    _string_to_descriptor = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    _string_to_descriptor.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _string_to_descriptor.restype = wintypes.BOOL

    _descriptor_to_string = _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW
    _descriptor_to_string.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _descriptor_to_string.restype = wintypes.BOOL

    _set_file_security = _advapi32.SetFileSecurityW
    _set_file_security.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    _set_file_security.restype = wintypes.BOOL

    _get_file_security = _advapi32.GetFileSecurityW
    _get_file_security.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _get_file_security.restype = wintypes.BOOL

    _local_free = _kernel32.LocalFree
    _local_free.argtypes = [ctypes.c_void_p]
    _local_free.restype = ctypes.c_void_p

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _CREATE_NEW = 1
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    _create_file = _kernel32.CreateFileW
    _create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SecurityAttributes),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _create_file.restype = wintypes.HANDLE

    _create_directory = _kernel32.CreateDirectoryW
    _create_directory.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
    _create_directory.restype = wintypes.BOOL

    _close_handle = _kernel32.CloseHandle
    _close_handle.argtypes = [wintypes.HANDLE]
    _close_handle.restype = wintypes.BOOL

    @contextmanager
    def _attributes(sddl: str) -> Iterator[_SecurityAttributes]:
        descriptor = ctypes.c_void_p()
        if not _string_to_descriptor(sddl, _SDDL_REVISION_1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        finally:
            _local_free(descriptor)

    def create_private_file(path: Path) -> int:
        """Create a new file that only its owner can open; return a descriptor to write it.

        The file does not exist before it has its protected list, and the handle
        is not shared, so no other process can hold it open.
        """
        with _attributes(FILE_SDDL) as attributes:
            handle = _create_file(
                str(path),
                _GENERIC_READ | _GENERIC_WRITE,
                0,
                ctypes.byref(attributes),
                _CREATE_NEW,
                _FILE_ATTRIBUTE_NORMAL,
                None,
            )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_NOINHERIT)
        except BaseException:
            _close_handle(handle)
            raise

    def create_private_directory(path: Path) -> None:
        """Create a directory that only its owner can use, with that list from the start."""
        with _attributes(DIRECTORY_SDDL) as attributes:
            if not _create_directory(str(path), ctypes.byref(attributes)):
                raise ctypes.WinError(ctypes.get_last_error())

    def _apply(path: Path, sddl: str) -> None:
        descriptor = ctypes.c_void_p()
        if not _string_to_descriptor(sddl, _SDDL_REVISION_1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            flags = _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION
            if not _set_file_security(str(path), flags, descriptor):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _local_free(descriptor)

    _FILE_LIST_DIRECTORY = 0x0001
    _FILE_READ_ATTRIBUTES = 0x0080
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _OPEN_EXISTING = 3
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400

    class _HandleInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    _get_handle_information = _kernel32.GetFileInformationByHandle
    _get_handle_information.argtypes = [wintypes.HANDLE, ctypes.POINTER(_HandleInformation)]
    _get_handle_information.restype = wintypes.BOOL

    def hold_directory(path: Path) -> int | None:
        """Open ``path`` itself, never a link's target; keep it open if it is a directory.

        The handle does not share delete access, so while it is open the
        directory cannot be renamed, deleted or replaced by a junction. Returns
        the handle, or ``None`` (nothing held) when ``path`` is a link or a file.
        """
        # Windows enforces sharing modes only for handles with data access: a
        # handle that can only read attributes would not stop a rename.
        handle = _create_file(
            str(path),
            _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        information = _HandleInformation()
        if not _get_handle_information(handle, ctypes.byref(information)):
            error = ctypes.WinError(ctypes.get_last_error())
            _close_handle(handle)
            raise error
        attributes = information.dwFileAttributes
        if (
            attributes & _FILE_ATTRIBUTE_DIRECTORY
            and not attributes & _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            return int(handle)
        _close_handle(handle)
        return None

    def release_handle(handle: int) -> None:
        """Close a handle returned by :func:`hold_directory`."""
        _close_handle(handle)

    def protect_file(path: Path) -> None:
        """Restrict a file to its owner."""
        _apply(path, FILE_SDDL)

    def protect_directory(path: Path) -> None:
        """Restrict a directory, and everything later created in it, to the owner."""
        _apply(path, DIRECTORY_SDDL)

    def read_dacl(path: Path) -> str:
        """Return the DACL of ``path`` as an SDDL string."""
        needed = wintypes.DWORD(0)
        _get_file_security(str(path), _DACL_SECURITY_INFORMATION, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(needed.value)
        if not _get_file_security(
            str(path),
            _DACL_SECURITY_INFORMATION,
            ctypes.cast(buffer, ctypes.c_void_p),
            needed.value,
            ctypes.byref(needed),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        text = wintypes.LPWSTR()
        if not _descriptor_to_string(
            ctypes.cast(buffer, ctypes.c_void_p),
            _SDDL_REVISION_1,
            _DACL_SECURITY_INFORMATION,
            ctypes.byref(text),
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return str(text.value)
        finally:
            _local_free(ctypes.cast(text, ctypes.c_void_p))

else:  # pragma: posix-only

    def create_private_file(path: Path) -> int:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def create_private_directory(path: Path) -> None:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def protect_file(path: Path) -> None:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def protect_directory(path: Path) -> None:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def read_dacl(path: Path) -> str:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def hold_directory(path: Path) -> int | None:
        raise NotImplementedError("Windows handles are only available on Windows")

    def release_handle(handle: int) -> None:
        raise NotImplementedError("Windows handles are only available on Windows")
