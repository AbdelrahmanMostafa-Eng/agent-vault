"""Recovery from states that a killed Agent-Vault 1.0.0 process leaves behind.

1.0.0 rotated keys through a ``.rotation-*`` directory and a journal whose
``prepared`` state was written before its copies were complete, and its
``restore --force`` moved the vault aside before installing the new copy. The
journal therefore cannot be trusted. Recovery here trusts only what it can
verify: every candidate database/key pair is probed on a scratch copy (SQLite
integrity check, layout, project row, and decryption of every payload). A pair
is installed only if its memory set contains every other verified copy's
memories; otherwise recovery stops and keeps every file.
"""

from __future__ import annotations

import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from . import db, fs, schema
from .crypto import derive_keys, key_fingerprint, load_key
from .errors import DiaristError, RecoveryRequiredError, RepositoryError
from .vault import (
    DATABASE_FILENAME,
    KEY_FILENAME,
    LEGACY_PREVIOUS_PREFIX,
    LEGACY_RESTORE_PREFIX,
    NOTICES,
    SIDECAR_SUFFIXES,
    STAGING_PREFIX,
    VaultPaths,
    decode_legacy_row,
    decode_row,
    discard_root_temp_dir,
    legacy_restore_leftovers,
    legacy_rotation_dirs,
    legacy_rows,
    make_root_temp_dir,
    move_aside_legacy_rotations,
    read_project,
    select_paths,
    stored_key_id,
)


@dataclass(frozen=True)
class Probe:
    """The verified content of one database/key pair."""

    database: Path
    key: Path
    project_id: str
    memory_ids: frozenset[str]
    verified_copy: Path


def _copy_database(source: Path, destination: Path) -> None:
    shutil.copyfile(source, destination)
    for suffix in ("-wal", "-journal"):
        sidecar = Path(f"{source}{suffix}")
        if sidecar.is_file() and not fs.is_link(sidecar):
            shutil.copyfile(sidecar, Path(f"{destination}{suffix}"))


def probe_pair(database: Path, key: Path, scratch: Path) -> Probe | None:
    """Verify a database/key pair on a scratch copy; return ``None`` if it is not complete."""
    if not database.is_file() or fs.is_link(database) or not key.is_file() or fs.is_link(key):
        return None
    copy = scratch / f"probe-{uuid.uuid4().hex}.db"
    try:
        master = load_key(key)
        _copy_database(database, copy)
        with db.connect(copy) as connection:
            if db.integrity_problems(connection):
                return None
            version = schema.check_supported(schema.read_version(connection))
            schema.check_shape(connection, version)
            project = read_project(connection)
            if version == schema.CURRENT_VERSION:
                if key_fingerprint(master) != stored_key_id(connection):
                    return None
                keys = derive_keys(master)
                ids = [
                    decode_row(row, master=master, keys=keys).id
                    for row in connection.execute("SELECT id, payload FROM memories")
                ]
            else:
                ids = [decode_legacy_row(row, master).id for row in legacy_rows(connection)]
            db.set_rollback_journal(connection)
    except (DiaristError, OSError, ValueError):
        return None
    return Probe(database, key, project["project_id"], frozenset(ids), copy)


def _choose(probes: list[Probe], live: tuple[Path, Path], location: Path) -> Probe:
    """Pick the authoritative pair: a superset of every other verified pair."""
    by_size = sorted(
        probes,
        key=lambda probe: (
            len(probe.memory_ids),
            probe.database == live[0],
            probe.key == live[1],
        ),
        reverse=True,
    )
    chosen = by_size[0]
    for other in by_size[1:]:
        if other.project_id != chosen.project_id or not other.memory_ids <= chosen.memory_ids:
            raise RecoveryRequiredError(
                f"Agent-Vault 1.0.0 left an interrupted key rotation in {location}, and the "
                "verified copies disagree about which memories exist. All files were kept; "
                "restore from a verified backup or contact support with the file list."
            )
    return chosen


def _install(chosen: Probe, paths: VaultPaths) -> None:
    """Make the chosen pair the live database and key, durably."""
    if not (chosen.database == paths.db and chosen.key == paths.key):
        if chosen.database != paths.db:
            for suffix in SIDECAR_SUFFIXES:
                sidecar = Path(f"{paths.db}{suffix}")
                if sidecar.exists():
                    sidecar.unlink()
            temporary = fs.temporary_sibling(paths.db)
            shutil.copyfile(chosen.verified_copy, temporary)
            fd = os.open(temporary, os.O_RDWR | getattr(os, "O_BINARY", 0))
            try:
                fs.fsync_fd(fd)
            finally:
                os.close(fd)
            fs.harden_file(temporary)
            fs.replace_durably(temporary, paths.db)
            fs.durable_step("legacy.database-installed")
        if chosen.key != paths.key:
            fs.write_atomic(paths.key, load_key(chosen.key))
            fs.durable_step("legacy.key-installed")


def _live_is_current(paths: VaultPaths) -> bool:
    if not paths.db.is_file() or fs.is_link(paths.db):
        return False
    try:
        with db.connect(paths.db, read_only=True) as connection:
            return schema.read_version(connection) >= schema.CURRENT_VERSION
    except DiaristError:
        return False


def recover_rotation(paths: VaultPaths) -> None:
    """Resolve 1.0.0 ``.rotation-*`` leftovers. Requires the exclusive lock."""
    directories = legacy_rotation_dirs(paths)
    if not directories:
        return
    for directory in directories:
        fs.reject_link(directory, "interrupted key rotation directory")
        if not directory.is_dir():
            raise RecoveryRequiredError(
                f"Interrupted key rotation path {directory.name} is not a directory; it was kept"
            )
    if _live_is_current(paths):
        # 1.0.0 cannot open a schema 2.0 database, so these leftovers predate it
        # (for example, they survived a restore). Never let them replace it.
        moved = move_aside_legacy_rotations(paths, "stale")
        NOTICES.append(
            "found leftovers of an interrupted Agent-Vault 1.0.0 key rotation that are older "
            f"than this vault's current format; they were not applied and were moved to {moved}"
        )
        return
    live = (paths.db, paths.key)
    databases = [paths.db]
    keys = [paths.key]
    for directory in directories:
        databases += [directory / name for name in ("live.db", "new.db", "old.db")]
        keys += [directory / name for name in ("live.key", "new.key", "old.key")]
    scratch = paths.storage / f"{STAGING_PREFIX}{uuid.uuid4().hex}"
    fs.make_private_dir(scratch)
    try:
        probes = [
            probe
            for database in databases
            for key in keys
            if (probe := probe_pair(database, key, scratch)) is not None
        ]
        if not probes:
            raise RecoveryRequiredError(
                f"Agent-Vault 1.0.0 left an interrupted key rotation in {directories[0]}, and no "
                "complete database and key pair could be verified. All files were kept; restore "
                "from a verified backup."
            )
        chosen = _choose(probes, live, directories[0])
        _install(chosen, paths)
        final = probe_pair(paths.db, paths.key, scratch)
        if final is None or final.memory_ids != chosen.memory_ids:
            raise RecoveryRequiredError(
                "Recovery of an interrupted 1.0.0 key rotation could not be verified; all "
                "remaining files were kept"
            )
    finally:
        fs.remove_tree(scratch)
    for directory in directories:
        fs.remove_tree(directory)
    fs.fsync_dir(paths.storage)
    fs.durable_step("legacy.rotation-resolved")


def recover_restore(root: Path) -> tuple[str | None, list[str]]:
    """Put back the vault that a killed 1.0.0 ``restore --force`` moved aside.

    Runs only when ``.diarist`` does not exist. The moved-aside vault
    (``.agentvault.previous-*``) is preferred; a staged restore copy is used
    only if no previous copy verifies. Leftovers that are not installed are
    kept (they may be the only copy of an archive) and made Git-ignored.
    """
    paths = select_paths(root)
    if paths.storage.exists():
        return None, [str(path) for path in legacy_restore_leftovers(root)]
    leftovers = legacy_restore_leftovers(root)
    previous = [path for path in leftovers if path.name.startswith(LEGACY_PREVIOUS_PREFIX)]
    staged = [path for path in leftovers if path.name.startswith(LEGACY_RESTORE_PREFIX)]
    # A locked temporary vault directory: if this process is killed, status
    # lists it and verify --repair removes it once it is stale.
    scratch = make_root_temp_dir(root)
    try:
        chosen: Path | None = None
        for group in (previous, staged):
            verified = [
                directory
                for directory in group
                if probe_pair(directory / DATABASE_FILENAME, directory / KEY_FILENAME, scratch)
            ]
            if len(verified) == 1:
                chosen = verified[0]
                break
            if len(verified) > 1:
                raise RecoveryRequiredError(
                    "Several interrupted 1.0.0 restores were found and more than one verifies; "
                    "all files were kept. Move the one you want to .diarist and run verify."
                )
        if chosen is None:
            raise RecoveryRequiredError(
                "An interrupted 1.0.0 restore was found, but no complete vault copy could be "
                "verified. All files were kept; restore from a verified backup."
            )
    finally:
        discard_root_temp_dir(scratch)
    try:
        os.rename(chosen, paths.storage)
    except OSError as exc:
        raise RepositoryError("Unable to put the interrupted restore back in place") from exc
    fs.fsync_dir(root)
    fs.durable_step("legacy.restore-resolved")
    kept = []
    for leftover in legacy_restore_leftovers(root):
        fs.ensure_self_ignoring(leftover)
        kept.append(str(leftover))
    return chosen.name, kept


__all__ = ["probe_pair", "recover_restore", "recover_rotation"]
