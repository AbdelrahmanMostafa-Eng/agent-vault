"""Owner-only access control for Windows files and directories.

POSIX permission bits do not exist on Windows. Agent-Vault instead replaces the
discretionary access-control list (DACL) of every vault file and directory with
a *protected* list that grants full control to the object's owner only, using
the well-known ``OWNER RIGHTS`` SID (``OW`` in SDDL). Protection stops
inheritance from the parent folder, so a project under a shared folder does not
pass broad read access down to the key.

What this cannot do: administrators can take ownership of any file, and backup
software running as SYSTEM with backup privileges can read files regardless of
their DACL. Those limits are documented in the security model.
"""

from __future__ import annotations

import re
import sys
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

    def protect_file(path: Path) -> None:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def protect_directory(path: Path) -> None:
        raise NotImplementedError("Windows access-control lists are only available on Windows")

    def read_dacl(path: Path) -> str:
        raise NotImplementedError("Windows access-control lists are only available on Windows")
