"""Typed errors shared by every Agent-Vault module.

Every expected failure is an :class:`AgentVaultError`. Messages are written to
be printed as-is: they never contain key material, decrypted memory content or
ciphertext. The CLI maps ``exit_code`` to the process exit status.
"""

from __future__ import annotations

import errno


class AgentVaultError(Exception):
    """Base class for every expected Agent-Vault failure."""

    exit_code = 1


class UsageError(AgentVaultError, ValueError):
    """Malformed command-line usage (exit code 2)."""

    exit_code = 2


class ValidationError(AgentVaultError, ValueError):
    """A user-supplied or persisted value violates the public contract."""


class EncryptionError(AgentVaultError, ValueError):
    """A key or encrypted payload cannot be safely processed."""


class RepositoryError(AgentVaultError, RuntimeError):
    """Invalid repository state or a persistence failure."""


class LifecycleError(AgentVaultError, RuntimeError):
    """An operational lifecycle command cannot complete safely."""


class VaultBusyError(RepositoryError):
    """Another Agent-Vault process holds the vault lock for too long."""


class RecoveryRequiredError(RepositoryError):
    """The vault is in an interrupted state that needs an explicit repair."""


_OS_REASONS = {
    errno.ENOSPC: "no space left on the device",
    errno.EROFS: "the file system is read-only",
    errno.EACCES: "permission denied",
    errno.EPERM: "operation not permitted",
    errno.ENOENT: "a required file or directory does not exist",
    errno.EEXIST: "a file or directory already exists",
    errno.ENOTDIR: "a path component is not a directory",
    errno.EISDIR: "a path is a directory",
    errno.ENAMETOOLONG: "a path is too long",
    errno.EMFILE: "too many open files",
    errno.EIO: "an input/output error occurred",
}
if hasattr(errno, "EDQUOT"):  # pragma: no branch
    _OS_REASONS[errno.EDQUOT] = "the disk quota is exceeded"


def describe_os_error(exc: OSError) -> str:
    """Return a short, path-free description of an operating-system error."""
    return _OS_REASONS.get(exc.errno or 0, "an operating-system error occurred")


def storage_error(action: str, exc: OSError) -> RepositoryError:
    """Translate an ``OSError`` into a safe :class:`RepositoryError`."""
    return RepositoryError(f"{action}: {describe_os_error(exc)}")
