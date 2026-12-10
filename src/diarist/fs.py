"""The single owner of filesystem operations for Diarist.

Every file and directory the vault creates goes through this module so that
permissions, link checks and durability (fsync) are applied the same way
everywhere:

* new files are created exclusively (``O_EXCL``) with owner-only access before
  any byte is written, then flushed with ``fsync`` (``F_FULLFSYNC`` on macOS);
* replacements are written to a temporary sibling and switched with an atomic
  ``os.replace``, after which the parent directory is flushed (POSIX);
* symlinks and Windows junctions are refused for every vault path.
"""

from __future__ import annotations

import errno
import os
import secrets
import shutil
import stat
import sys
from pathlib import Path

from . import _winsec
from .errors import RepositoryError, ValidationError, storage_error

IS_WINDOWS = sys.platform == "win32"
IS_DARWIN = sys.platform == "darwin"

PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700
GITIGNORE_NAME = ".gitignore"
GITIGNORE_CONTENT = b"# Created by Diarist. Never commit this directory: it holds the key.\n*\n"

_OPEN_EXTRA = (
    getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOINHERIT", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def durable_step(name: str) -> None:
    """Mark a point at which the on-disk state is durable and self-consistent.

    Production code calls this after every fsync, atomic rename and database
    commit that changes what a later process would observe. It does nothing;
    the crash tests replace it to kill the process at each named step.
    """


def is_link(path: Path) -> bool:
    """Return whether ``path`` is a symlink or a Windows reparse point (junction)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def reject_link(path: Path, label: str) -> None:
    """Refuse symlinks and junctions for a vault-controlled path."""
    try:
        linked = is_link(path)
    except OSError as exc:
        raise ValidationError(f"unable to inspect {label}") from exc
    if linked:
        raise ValidationError(f"{label} must not be a symlink")


def fsync_fd(fd: int) -> None:
    """Flush a file descriptor to stable storage."""
    if sys.platform == "darwin":  # pragma: darwin-only
        import fcntl

        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def fsync_dir(path: Path) -> None:
    """Flush directory metadata (renames, creations) to stable storage.

    Windows cannot open a directory for flushing; NTFS journals metadata
    changes itself, so this is a no-op there.
    """
    if IS_WINDOWS:  # pragma: windows-only
        return
    try:  # pragma: posix-only
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            fsync_fd(fd)
        finally:
            os.close(fd)
    except OSError as exc:  # pragma: posix-only
        raise storage_error("Unable to durably update Diarist storage", exc) from exc


def harden_file(path: Path) -> None:
    """Restrict an existing regular file to its owner."""
    reject_link(path, "Diarist storage file")
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise RepositoryError("Unable to inspect Diarist storage file") from exc
    if not stat.S_ISREG(info.st_mode):
        raise RepositoryError("Diarist storage file must be a regular file")
    try:
        if IS_WINDOWS:  # pragma: windows-only
            _winsec.protect_file(path)
        else:  # pragma: posix-only
            os.chmod(path, PRIVATE_FILE_MODE)
    except OSError as exc:
        raise storage_error("Unable to restrict Diarist file permissions", exc) from exc


def harden_dir(path: Path) -> None:
    """Restrict an existing directory to its owner."""
    reject_link(path, "Diarist storage directory")
    if not path.is_dir():
        raise RepositoryError("Diarist storage path is not a directory")
    try:
        if IS_WINDOWS:  # pragma: windows-only
            _winsec.protect_directory(path)
        else:  # pragma: posix-only
            os.chmod(path, PRIVATE_DIR_MODE)
    except OSError as exc:
        raise storage_error("Unable to restrict Diarist directory permissions", exc) from exc


def make_private_dir(path: Path, *, exist_ok: bool = False) -> None:
    """Create a directory that only the owner can use."""
    reject_link(path, "Diarist storage directory")
    try:
        if sys.platform == "win32":  # pragma: windows-only
            _winsec.create_private_directory(path)
        else:  # pragma: posix-only
            os.mkdir(path, PRIVATE_DIR_MODE)
    except FileExistsError:
        if not exist_ok:
            raise
    except OSError as exc:
        raise storage_error("Unable to create a Diarist directory", exc) from exc
    else:
        # The new entry must survive a power loss too (a backup directory, say).
        fsync_dir(path.parent)
    harden_dir(path)


def permission_problem(path: Path, info: os.stat_result | None = None) -> str | None:
    """Explain why ``path`` is readable by others, or return ``None``."""
    if IS_WINDOWS:  # pragma: windows-only
        try:
            return _winsec.dacl_problem(_winsec.read_dacl(path))
        except OSError:
            return "the access-control list cannot be read"
    mode = stat.S_IMODE((info or os.lstat(path)).st_mode)  # pragma: posix-only
    if mode & 0o077:  # pragma: posix-only
        return f"mode {mode:04o} gives access to other users; expected 0600"
    return None  # pragma: posix-only


def create_private_fd(path: Path) -> int:
    """Create ``path`` exclusively, owner-only from its first instant; return a descriptor.

    On POSIX the creation mode is 0600 (the umask can only narrow it); on
    Windows the file is created with its protected access list. Fails if
    anything, including a link, already exists at ``path``.
    """
    if sys.platform == "win32":  # pragma: windows-only
        return _winsec.create_private_file(path)
    fd = os.open(  # pragma: posix-only
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN_EXTRA, PRIVATE_FILE_MODE
    )
    os.fchmod(fd, PRIVATE_FILE_MODE)  # pragma: posix-only
    return fd  # pragma: posix-only


def write_new_file(path: Path, data: bytes) -> None:
    """Create ``path`` exclusively with owner-only access and durable content."""
    fd = create_private_fd(path)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        fsync_fd(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    os.close(fd)


def temporary_sibling(path: Path, tag: str = "tmp") -> Path:
    """Return an unused hidden path next to ``path`` for an atomic replacement."""
    return path.with_name(f".{path.name}.{secrets.token_hex(8)}.{tag}")


def write_atomic(path: Path, data: bytes) -> None:
    """Durably replace ``path`` with ``data`` in one atomic rename."""
    temporary = temporary_sibling(path)
    try:
        write_new_file(temporary, data)
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    fsync_dir(path.parent)


def replace_durably(source: Path, destination: Path) -> None:
    """Atomically rename ``source`` over ``destination`` and flush the directory."""
    os.replace(source, destination)
    fsync_dir(destination.parent)


def publish_new(source: Path, destination: Path) -> None:
    """Move ``source`` to ``destination``, raising FileExistsError rather than replacing.

    The check and the move are one step: a file that appears at
    ``destination`` at the last moment is kept. Where hard links fail, the
    check and the move are separate steps, as in 1.0.0, and such a file can
    be replaced.
    """
    if sys.platform == "win32":  # pragma: windows-only
        os.rename(source, destination)  # never replaces an existing file on Windows
    else:  # pragma: posix-only
        try:
            os.link(source, destination)
        except FileExistsError:
            raise
        except OSError as exc:
            # No hard links here, whatever the error says: FAT and exFAT give
            # EPERM, FUSE file systems without link() ENOSYS, shares others.
            if os.path.lexists(destination):
                raise FileExistsError(errno.EEXIST, "File exists", str(destination)) from exc
            os.rename(source, destination)
        else:
            fsync_dir(destination.parent)
            durable_step("publish.linked")
            os.unlink(source)
    fsync_dir(destination.parent)


def rename_directory_new(source: Path, destination: Path) -> None:
    """Atomically move a directory, including when an empty destination races us."""
    if sys.platform == "win32":  # pragma: windows-only
        os.rename(source, destination)
        return

    import ctypes  # pragma: posix-only

    libc = ctypes.CDLL(None, use_errno=True)  # pragma: posix-only
    src, dst = os.fsencode(source), os.fsencode(destination)  # pragma: posix-only
    if sys.platform == "darwin":  # pragma: darwin-only
        result = libc.renamex_np(src, dst, 4)  # RENAME_EXCL
    else:  # pragma: posix-only
        rename = getattr(libc, "renameat2", None)
        if rename is None:
            raise RepositoryError("This system lacks atomic no-replace directory rename support")
        result = rename(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
    if result != 0:  # pragma: posix-only
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def read_private_file(path: Path, label: str, *, max_bytes: int) -> bytes:
    """Read a small owner-only file without following links.

    The file is checked through the open descriptor, so it cannot be swapped
    for a link or a different file between the check and the read.
    """
    reject_link(path, label)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValidationError(f"{label} must be a regular file")
        fd = os.open(path, os.O_RDONLY | _OPEN_EXTRA)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise storage_error(f"Unable to open {label}", exc) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError(f"{label} must be a regular file")
        if info.st_size > max_bytes:
            raise ValidationError(f"{label} is larger than expected")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise ValidationError(f"{label} is larger than expected")
    return data


# Deeper trees are never created by Diarist; refusing them keeps a planted
# tree from exhausting the recursion limit or the open-file limit.
MAX_TREE_DEPTH = 64
_DIRECTORY_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def remove_tree(path: Path) -> None:
    """Delete a directory tree without ever following a link.

    Cleanup can run in folders other accounts can write to (a backup
    destination such as /tmp), where an entry can be replaced by a link while
    the tree is being deleted. On POSIX every step therefore goes through an
    open directory descriptor: each directory is opened relative to its
    parent with ``O_NOFOLLOW``, and its entries are deleted inside it, so a
    swapped-in link is refused or removed, never followed.

    Each directory's ``.gitignore`` is deleted last, so an interruption never
    leaves a key, an archive or a database copy in a directory that Git has
    stopped ignoring.
    """
    if is_link(path) or not path.is_dir():
        path.unlink()
        return
    if sys.platform == "win32":  # pragma: windows-only
        _remove_tree_by_path(path, 0)
    else:  # pragma: posix-only
        _remove_tree_below(path)


def _remove_tree_below(path: Path) -> None:  # pragma: posix-only
    parent = os.open(path.parent, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        _remove_tree_at(parent, path.name, 0)
    finally:
        os.close(parent)


def _remove_tree_at(parent: int, name: str, depth: int) -> None:  # pragma: posix-only
    if depth > MAX_TREE_DEPTH:
        raise OSError(errno.ELOOP, "directory tree too deep to remove", name)
    directory = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
    try:
        with os.scandir(directory) as entries:
            listed = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in entries]
        for child, is_directory in sorted(listed, key=lambda item: item[0] == GITIGNORE_NAME):
            if is_directory:
                _remove_tree_at(directory, child, depth + 1)
            else:
                os.unlink(child, dir_fd=directory)
    finally:
        os.close(directory)
    os.rmdir(name, dir_fd=parent)


def _remove_tree_by_path(path: Path, depth: int) -> None:  # pragma: windows-only
    # Windows has no descriptor-relative deletion. Instead each directory is
    # opened itself (never a link's target) and held, without delete sharing,
    # while its entries are removed by path: neither it nor any directory above
    # it in the tree can be renamed or swapped for a junction meanwhile. An
    # entry that is a link or a file is removed itself, never entered.
    if depth > MAX_TREE_DEPTH:
        raise OSError(errno.ELOOP, "directory tree too deep to remove", str(path))
    handle = _winsec.hold_directory(path)
    if handle is None:
        path.unlink()
        return
    try:
        for entry in sorted(path.iterdir(), key=lambda entry: entry.name == GITIGNORE_NAME):
            _remove_tree_by_path(entry, depth + 1)
    finally:
        _winsec.release_handle(handle)
    path.rmdir()


def ensure_self_ignoring(directory: Path) -> bool:
    """Make Git ignore everything in ``directory``; return whether a file was written."""
    target = directory / GITIGNORE_NAME
    reject_link(target, "Diarist .gitignore")
    try:
        current = target.read_bytes()
    except FileNotFoundError:
        current = None
    except OSError as exc:
        raise storage_error("Unable to read the vault .gitignore", exc) from exc
    if current is not None and "*" in {
        line.strip() for line in current.decode("utf-8", "replace").splitlines()
    }:
        return False
    write_atomic(target, GITIGNORE_CONTENT)
    return True


def same_file(first: Path, second: Path) -> bool:
    """Return whether two existing paths refer to the same file or directory."""
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def free_bytes(path: Path) -> int:
    """Return the free space, in bytes, on the file system holding ``path``."""
    return shutil.disk_usage(path).free
