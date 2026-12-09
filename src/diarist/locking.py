"""The vault lock: one inter-process protocol for every Diarist operation.

* Readers (``fetch``, ``status``, ``verify``, ``backup``) take a *shared* lock;
  writers (``record``, ``forget``, ``migrate``, ``rotate-key``, ``restore``,
  repairs and every recovery step) take an *exclusive* lock.
* The lock lives in ``.diarist/.operation.lock`` and uses ``flock`` on POSIX,
  exactly like Agent-Vault 1.0.0, so a 1.0.0 writer and a 1.1 process exclude
  each other. Windows uses ``LockFileEx`` on the same file.
* A shared lock is never upgraded in place. A reader that discovers recovery
  work releases its lock, takes the exclusive lock and re-reads the state.
* After acquiring, the holder checks that the locked file is still the file at
  the lock path, so a lock taken on a replaced directory is never trusted.
* Waiting is bounded by ``DIARIST_LOCK_TIMEOUT`` seconds (default 30).
"""

from __future__ import annotations

import errno
import math
import os
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType

from . import fs
from .errors import RepositoryError, VaultBusyError, describe_os_error, storage_error
from .fs import reject_link

LOCK_FILENAME = ".operation.lock"
DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 86_400.0

_OPEN_FLAGS = (
    os.O_RDWR
    | os.O_CREAT
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOINHERIT", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_READ_FLAGS = (_OPEN_FLAGS & ~(os.O_RDWR | os.O_CREAT)) | os.O_RDONLY
_EXISTING_FLAGS = _OPEN_FLAGS & ~os.O_CREAT


def lock_timeout() -> float:
    """Return the configured lock wait in seconds."""
    raw = os.environ.get(
        "DIARIST_LOCK_TIMEOUT", os.environ.get("AGENT_VAULT_LOCK_TIMEOUT", "")
    ).strip()
    if not raw:
        return DEFAULT_TIMEOUT
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not (0 <= value <= MAX_TIMEOUT):
        raise RepositoryError(
            f"DIARIST_LOCK_TIMEOUT must be a number of seconds between 0 and {MAX_TIMEOUT:g}"
        )
    return value


if sys.platform == "win32":  # pragma: windows-only
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    _lock_file_ex = _kernel32.LockFileEx
    _lock_file_ex.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_Overlapped),
    ]
    _lock_file_ex.restype = wintypes.BOOL
    _unlock_file_ex = _kernel32.UnlockFileEx
    _unlock_file_ex.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_Overlapped),
    ]
    _unlock_file_ex.restype = wintypes.BOOL

    _LOCKFILE_FAIL_IMMEDIATELY = 0x1
    _LOCKFILE_EXCLUSIVE_LOCK = 0x2
    _ERROR_LOCK_VIOLATION = 33
    _ERROR_IO_PENDING = 997
    _WHOLE_FILE = 0xFFFFFFFF

    def _try_lock(fd: int, exclusive: bool) -> bool:
        handle = msvcrt.get_osfhandle(fd)
        flags = _LOCKFILE_FAIL_IMMEDIATELY | (_LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0)
        overlapped = _Overlapped()
        if _lock_file_ex(handle, flags, 0, _WHOLE_FILE, _WHOLE_FILE, ctypes.byref(overlapped)):
            return True
        error = ctypes.get_last_error()
        if error in (_ERROR_LOCK_VIOLATION, _ERROR_IO_PENDING):
            return False
        raise ctypes.WinError(error)

    def _unlock(fd: int) -> None:
        handle = msvcrt.get_osfhandle(fd)
        overlapped = _Overlapped()
        if not _unlock_file_ex(handle, 0, _WHOLE_FILE, _WHOLE_FILE, ctypes.byref(overlapped)):
            raise ctypes.WinError(ctypes.get_last_error())

else:  # pragma: posix-only
    import fcntl

    def _try_lock(fd: int, exclusive: bool) -> bool:
        operation = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
        try:
            fcntl.flock(fd, operation)
        except BlockingIOError:
            return False
        return True

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


class VaultLock:
    """Inter-process shared/exclusive lock for one vault directory."""

    def __init__(
        self,
        storage: Path,
        *,
        exclusive: bool,
        timeout: float | None = None,
        create: bool = True,
    ) -> None:
        self.storage = storage
        self.path = storage / LOCK_FILENAME
        self.exclusive = exclusive
        self.timeout = lock_timeout() if timeout is None else timeout
        # create=False: only lock a lock file that exists (cleanup must never
        # create one inside a directory its owner is deleting).
        self.create = create
        self._fd: int | None = None

    def __enter__(self) -> VaultLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.release()

    @property
    def held(self) -> bool:
        return self._fd is not None

    def _open(self) -> int:
        reject_link(self.path, "Diarist operation lock")
        try:
            fd = os.open(self.path, _OPEN_FLAGS if self.create else _EXISTING_FLAGS, 0o600)
        except FileNotFoundError as exc:
            raise RepositoryError("Diarist repository is not initialized") from exc
        except OSError as exc:
            # A shared lock needs only read access to an existing lock file, so
            # reading still works on a read-only file system or copy, where no
            # writer can run anyway.
            if self.exclusive or exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise storage_error("Unable to acquire the Diarist operation lock", exc) from exc
            try:
                fd = os.open(self.path, _READ_FLAGS)
            except FileNotFoundError as missing:
                # Without a lock file nothing can exclude writers, and a read-only
                # mount does not prove there are none (another mount may be
                # writable), so reading without the lock is refused.
                raise RepositoryError(
                    "This vault has no lock file and one cannot be created here "
                    f"({describe_os_error(exc)}); open it once where it is writable, "
                    "or read a writable copy"
                ) from missing
            except OSError as retry:
                raise storage_error(
                    "Unable to acquire the Diarist operation lock", retry
                ) from retry
        return fd

    def _is_current(self, fd: int) -> bool:
        try:
            held = os.fstat(fd)
            current = os.lstat(self.path)
        except OSError:
            return False
        return (held.st_dev, held.st_ino) == (current.st_dev, current.st_ino)

    def acquire(self) -> None:
        """Wait for the lock, up to the configured timeout."""
        if self.held:
            raise RepositoryError("Diarist lock is already held by this operation")
        if not self.storage.is_dir():
            raise RepositoryError("Diarist repository is not initialized")
        deadline = time.monotonic() + self.timeout
        delay = 0.005
        while True:
            fd = self._open()
            try:
                locked = _try_lock(fd, self.exclusive)
            except OSError as exc:
                os.close(fd)
                raise storage_error("Unable to acquire the Diarist operation lock", exc) from exc
            if locked:
                if self._is_current(fd):
                    self._fd = fd
                    return
                _unlock(fd)
                os.close(fd)
                continue
            os.close(fd)
            if time.monotonic() >= deadline:
                kind = "exclusive" if self.exclusive else "shared"
                raise VaultBusyError(
                    f"Diarist is busy: another diarist process is using this vault "
                    f"(waited {self.timeout:g}s for a {kind} lock). Try again, or raise "
                    "DIARIST_LOCK_TIMEOUT."
                )
            time.sleep(delay)
            delay = min(delay * 2, 0.1)

    def release(self) -> None:
        """Release the lock if held."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            _unlock(fd)
        except OSError as exc:
            raise storage_error("Unable to release the Diarist operation lock", exc) from exc
        finally:
            os.close(fd)


@contextmanager
def name_migration_lock(storage: Path) -> Iterator[VaultLock]:
    """Keep the 1.x operation lock across rename, including on Windows."""
    if sys.platform != "win32":  # pragma: posix-only
        with VaultLock(storage, exclusive=True) as lock:
            yield lock
        return

    # An open file below a directory blocks a Windows rename. Open the same
    # lock through a hard link outside it and check its identity after locking.
    # Only the lock file has a second name. A crash leaves at most an ignored
    # temporary directory which verify --repair can collect once it is stale.
    scratch = storage.parent / f".diarist.tmp-{uuid.uuid4().hex}"  # pragma: windows-only
    with VaultLock(storage, exclusive=True) as original:  # pragma: windows-only
        fs.make_private_dir(scratch)
        try:
            fs.ensure_self_ignoring(scratch)
            os.link(original.path, scratch / LOCK_FILENAME)
            fs.durable_step("name.alias-prepared")
        except BaseException:
            fs.remove_tree(scratch)
            raise
    try:  # pragma: windows-only
        with VaultLock(scratch, exclusive=True, create=False) as alias:
            fs.durable_step("name.alias-locked")
            yield alias
    finally:  # pragma: windows-only
        fs.remove_tree(scratch)
