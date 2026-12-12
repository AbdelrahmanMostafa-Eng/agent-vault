"""Operational lifecycle: status, verify/repair, migrate, backup, restore, rotate-key, forget.

Every function here takes the vault lock through :mod:`diarist.vault` and
uses the crash-safe switch protocol described there.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import stat
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import db, fs, schema
from .archive import (
    ARCHIVE_ERRORS,
    FREE_SPACE_MARGIN,
    MANIFEST_NAME,
    build_manifest,
    check_central_directory,
    inspect_archive,
    parse_manifest,
    snapshot_database,
    stream_member,
    summarize_database,
    write_archive,
    write_internal_backup,
)
from .crypto import derive_keys, generate_key, index_token, load_key, search_token
from .errors import DiaristError, LifecycleError, RepositoryError, ValidationError
from .gitguard import exposed_to_git, tracked_vault_files, tracked_warning
from .legacy import recover_restore
from .locking import LOCK_FILENAME, VaultLock, name_migration_lock
from .output import shell_command
from .validation import (
    canonical_sort_key,
    normalize_root,
    validate_archive_path,
    validate_memory,
    validate_memory_id,
    validate_timestamp,
)
from .vault import (
    DATABASE_FILENAME,
    KEY_FILENAME,
    OLD_STORAGE_DIRNAME,
    PENDING_KEY_FILENAME,
    SIDECAR_SUFFIXES,
    STAGING_PREFIX,
    STALE_AFTER_SECONDS,
    STORAGE_DIRNAME,
    Session,
    VaultPaths,
    _session,
    automatic_backups,
    count_memories,
    decode_row,
    discard_locked_dir,
    discard_root_temp_dir,
    display_id,
    encode_payload,
    finalize_pending_key,
    ignore_legacy_restore_leftovers,
    insert_tags,
    install_root_temp_dir,
    legacy_restore_leftovers,
    legacy_rotation_dirs,
    make_locked_dir,
    make_root_temp_dir,
    migrate_database,
    migrate_locked,
    move_aside_legacy_restore_leftovers,
    move_aside_legacy_rotations,
    open_vault,
    protect_storage,
    read_project,
    recover,
    refuse_legacy_leftovers,
    remove_if_abandoned,
    resolve_key,
    root_temp_dirs,
    stored_key_id,
    tag_tokens,
    vault_paths,
)

__all__ = [
    "LifecycleError",
    "backup",
    "forget",
    "migrate",
    "migrate_name",
    "restore",
    "rotate_key",
    "status",
    "verify",
]


# --- Inspection ---------------------------------------------------------------------


def _mode(path: Path) -> str:
    if fs.IS_WINDOWS:  # pragma: windows-only
        return "owner-only" if fs.permission_problem(path) is None else "shared"
    return oct(stat.S_IMODE(os.lstat(path).st_mode))  # pragma: posix-only


def _git_warnings(root: Path) -> tuple[list[str], list[str]]:
    tracked = tracked_vault_files(root) or []
    warnings = [tracked_warning(tracked)] if tracked else []
    return tracked, warnings


def check_session(session: Session, *, strict_index: bool = True) -> dict[str, Any]:
    """Verify everything a session can see; raise on the first fatal problem."""
    count, warnings = check_contents(session, strict_index=strict_index)
    return {
        "status": "ok",
        "schema_version": schema.format_version(session.version),
        "project_id": session.project["project_id"],
        "memory_count": count,
        "database_integrity": "ok",
        "key_permissions": _mode(session.key_source),
        "database_permissions": _mode(session.paths.db),
        "warnings": warnings,
    }


def check_contents(session: Session, *, strict_index: bool = True) -> tuple[int, list[str]]:
    """Check the database, every memory and the index; return the count and warnings.

    ``strict_index=False`` turns index problems of a 1.0.0-format vault into a
    warning: 1.1 does not use that index (it filters such vaults by decrypting),
    and the repair upgrades the vault, which a backup should not require.
    """
    connection = session.connection
    if db.integrity_problems(connection):
        raise LifecycleError("Diarist database integrity check failed")
    validate_timestamp(session.project["created_at"], "project created_at", stored=True)
    columns = "id, created_at, payload" + ("" if session.legacy else ", sort_key, kind_token")
    has_legacy_index = session.legacy and schema.table_exists(connection, "memory_tags")
    if has_legacy_index:
        columns += ", kind_token"
    tags: dict[str, set[str]] = {}
    if session.legacy and not has_legacy_index:
        tag_rows: list[sqlite3.Row] = []
    else:
        tag_rows = connection.execute("SELECT memory_id, tag_token FROM memory_tags").fetchall()
    for row in tag_rows:
        tags.setdefault(str(row["memory_id"]), set()).add(str(row["tag_token"]))
    index_problems = 0
    invalid_text: list[str] = []
    count = 0
    for row in connection.execute(f"SELECT {columns} FROM memories"):
        try:
            memory = session.decode(row)
        except RepositoryError as exc:
            if "does not match the identifier" in str(exc):
                raise LifecycleError(str(exc)) from exc
            raise LifecycleError(
                f"Memory {display_id(row['id'])} failed integrity verification"
            ) from exc
        if memory.created_at != row["created_at"]:
            raise LifecycleError(f"Memory {memory.id} timestamp is inconsistent")
        validate_timestamp(row["created_at"], "memory row created_at", stored=True)
        if session.keys is not None:
            keys = session.keys
            expected_kind = index_token(keys.index_key, "kind", memory.kind)
            expected_tags = set(tag_tokens(keys, memory))
            if row["sort_key"] != canonical_sort_key(memory.created_at):
                index_problems += 1
        elif has_legacy_index:
            expected_kind = search_token(session.master, memory.kind)
            expected_tags = {search_token(session.master, tag) for tag in memory.tags}
        else:
            expected_kind, expected_tags = None, set()
        if expected_kind is not None:
            if row["kind_token"] != expected_kind or tags.pop(memory.id, set()) != expected_tags:
                index_problems += 1
        try:
            validate_memory(memory)
        except ValidationError:
            invalid_text.append(memory.id)
        count += 1
    if any(tags.values()):
        index_problems += len(tags)
    warnings = []
    if index_problems:
        message = (
            f"The search index does not match the encrypted memories ({index_problems} "
            "problem(s)); run 'diarist verify --repair' to rebuild it from the payloads"
        )
        if strict_index or not session.legacy:
            raise LifecycleError(message)
        warnings.append(message)
    if invalid_text:
        warnings.append(
            f"{len(invalid_text)} memory(ies) recorded by an older version contain characters "
            "that new input rejects; fetch escapes them. Remove them with 'diarist forget' "
            "if they are not needed: " + ", ".join(invalid_text[:10])
        )
    return count, warnings


def status(root: Path) -> dict[str, Any]:
    """Report repository state without decrypting memory content."""
    paths = vault_paths(root)
    result: dict[str, Any] = {
        "initialized": False,
        "root_path": str(paths.root),
        "storage_path": str(paths.storage),
        "database_exists": paths.db.is_file(),
        "key_exists": paths.key.is_file(),
        "interrupted_restore": [path.name for path in legacy_restore_leftovers(paths.root)],
        "incomplete_initializations": [path.name for path in root_temp_dirs(paths.root)],
    }
    if result["interrupted_restore"]:
        result["repair"] = shell_command("diarist", "verify", "--repair", str(paths.root))
        try:
            ignore_legacy_restore_leftovers(paths.root)  # they hold a key
        except (DiaristError, OSError):
            pass
    if not paths.storage.exists() and not fs.is_link(paths.storage):
        return result
    if fs.is_link(paths.storage) or not paths.storage.is_dir():
        raise LifecycleError("Diarist storage path is not a safe directory")
    has_key = paths.key.is_file() or paths.pending_key.is_file()
    if not paths.db.is_file() or not has_key:
        return result
    with open_vault(paths, write=False) as session:
        result.update(
            {
                "initialized": True,
                "key_exists": True,
                "schema_version": schema.format_version(session.version),
                "memory_count": count_memories(session),
                "migration_needed": session.legacy,
                "key_switch_pending": session.key_source == paths.pending_key,
            }
        )
    tracked, warnings = _git_warnings(paths.root)
    result["automatic_backups"] = [path.name for path in automatic_backups(paths)]
    result["git_tracked_files"] = tracked
    result["git_ignored"] = (paths.storage / fs.GITIGNORE_NAME).is_file()
    result["warnings"] = warnings
    return result


def verify(root: Path, *, repair: bool = False) -> dict[str, Any]:
    """Verify the key, schema, SQLite integrity, every payload and the search index."""
    if repair:
        return _repair(root)
    paths = vault_paths(root)
    with open_vault(paths, write=False) as session:
        report = check_session(session)
        if session.legacy:
            report["warnings"].append(
                "This vault uses the 1.0.0 format; the next write (or 'diarist migrate') "
                "upgrades it after taking an automatic backup"
            )
    _, git_warnings = _git_warnings(paths.root)
    report["warnings"] += git_warnings
    try:
        if os.lstat(paths.key).st_nlink > 1:
            report["warnings"].append(
                "The key file has other hard links; another path can read or replace it"
            )
    except OSError:
        pass
    backups = automatic_backups(paths)
    if backups:
        report["warnings"].append(
            f"{len(backups)} automatic backup(s) in {paths.backups} contain the key and memories; "
            "delete them once they are no longer needed"
        )
    return report


def _rebuild_index(session: Session) -> int:
    """Recompute kind tokens, sort keys and tag tokens from the payloads."""
    keys = session.current_keys
    connection = session.connection
    changed = 0
    with db.transaction(connection):
        existing: dict[str, set[str]] = {}
        for row in connection.execute("SELECT memory_id, tag_token FROM memory_tags").fetchall():
            existing.setdefault(str(row[0]), set()).add(str(row[1]))
        ids = [row[0] for row in connection.execute("SELECT id FROM memories")]
        valid_ids = set()
        for memory_id in ids:
            row = connection.execute(
                "SELECT id, created_at, payload, sort_key, kind_token FROM memories WHERE id = ?",
                (memory_id,),
            ).fetchone()
            memory = session.decode(row)
            valid_ids.add(memory.id)
            kind = index_token(keys.index_key, "kind", memory.kind)
            sort_key = canonical_sort_key(memory.created_at)
            if row["kind_token"] != kind or row["sort_key"] != sort_key:
                connection.execute(
                    "UPDATE memories SET kind_token = ?, sort_key = ? WHERE id = ?",
                    (kind, sort_key, memory.id),
                )
                changed += 1
            if existing.get(memory.id, set()) != set(tag_tokens(keys, memory)):
                connection.execute("DELETE FROM memory_tags WHERE memory_id = ?", (memory.id,))
                insert_tags(connection, keys, memory)
                changed += 1
        stray = [memory_id for memory_id in existing if memory_id not in valid_ids]
        for memory_id in stray:
            connection.execute("DELETE FROM memory_tags WHERE memory_id = ?", (memory_id,))
        changed += len(stray)
    return changed


def _remove_stale_root_temporaries(root: Path) -> list[str]:
    """Delete ``.diarist.tmp-*`` directories that a killed init or restore left.

    They never hold the only copy of anything: a killed init held a new,
    empty vault, and a killed restore a copy of its archive. Only directories
    untouched for ten minutes and not locked by a running command are removed.
    """
    removed = []
    for directory in root_temp_dirs(root):
        try:
            if remove_if_abandoned(directory):
                removed.append(directory.name)
        except OSError:
            continue
    return removed


def _repair(root: Path) -> dict[str, Any]:
    paths = vault_paths(root)
    actions: list[str] = []
    if not paths.storage.exists() and legacy_restore_leftovers(paths.root):
        restored_from, kept = recover_restore(paths.root)
        actions.append(
            f"put back the vault that an interrupted 1.0.0 restore had moved to {restored_from}"
        )
        if kept:
            actions.append(
                "kept other restore leftovers (made Git-ignored): "
                + ", ".join(Path(item).name for item in kept)
            )
    removed = _remove_stale_root_temporaries(paths.root)
    if removed:
        actions.append(
            "removed directories left by an interrupted init or restore: " + ", ".join(removed)
        )
    if not paths.storage.exists():
        raise RepositoryError(
            f"Diarist is not initialized at {paths.root}. Run 'diarist init' first."
        )
    with VaultLock(paths.storage, exclusive=True):
        had_rotation = bool(legacy_rotation_dirs(paths))
        if protect_storage(paths, include_key=True):
            actions.append(
                "restricted the key file to its owner; it was readable by others, so consider "
                "'diarist rotate-key' and treat earlier copies of the key as exposed"
            )
        recover(paths)
        if had_rotation:
            actions.append("resolved an interrupted 1.0.0 key rotation")
        moved = move_aside_legacy_restore_leftovers(paths)
        if moved is not None:
            actions.append(
                "moved what an interrupted 1.0.0 restore left next to this vault (an older "
                f"database and key) into {moved}"
            )
        migration = migrate_locked(paths)
        if migration["status"] == "migrated":
            actions.append(
                f"migrated schema {migration['from']} to 2.0 (backup: {migration['backup']})"
            )
        with _session(paths, exclusive=True) as session:
            changed = _rebuild_index(session)
            if changed:
                actions.append(
                    f"rebuilt {changed} search index entr(y/ies) from the encrypted payloads"
                )
    report = verify(paths.root)
    report["repaired"] = actions
    return report


def migrate(root: Path) -> dict[str, Any]:
    """Migrate an older repository after an automatic, verified backup."""
    paths = vault_paths(root)
    with open_vault(paths, write=True, migrate=False):
        pass
    try:
        with VaultLock(paths.storage, exclusive=True):
            return dict(migrate_locked(paths))
    except RepositoryError as exc:
        if "migration failed" in str(exc).lower():
            raise LifecycleError(str(exc)) from exc
        raise


def migrate_name(root: Path) -> dict[str, Any]:
    """Verify and atomically rename the whole vault. The name is the commit record."""
    paths = vault_paths(root)
    destination = VaultPaths(paths.root)
    fs.reject_link(paths.storage, "Diarist storage directory")
    if paths == destination:
        with VaultLock(paths.storage, exclusive=True):
            with _session(paths, exclusive=False) as session:
                report = check_session(session)
        return {**report, "status": "already-current", "storage_path": str(paths.storage)}

    with name_migration_lock(paths.storage) as lock:
        if vault_paths(root) != paths or not fs.same_file(lock.path, paths.lock):
            raise RepositoryError(
                "The vault moved while waiting. Run 'diarist migrate-name' again."
            )
        with _session(paths, exclusive=False) as session:
            check_session(session)
        fs.durable_step("name.verified-old")
        fs.ensure_self_ignoring(paths.storage)
        ignore_legacy_restore_leftovers(paths.root)
        fs.durable_step("name.git-protected")
        fs.rename_directory_new(paths.storage, destination.storage)
        fs.durable_step("name.renamed")
        fs.fsync_dir(paths.root)
        fs.durable_step("name.parent-synced")
        with _session(destination, exclusive=False) as session:
            report = check_session(session)
        fs.durable_step("name.verified-new")
    return {**report, "status": "renamed", "storage_path": str(destination.storage)}


# --- Backup -------------------------------------------------------------------------


def _refuse_vault_destination(part: str) -> LifecycleError:
    return LifecycleError(
        f"Refusing to write a backup inside a Diarist directory ({part}): it could replace "
        "the key or database and would be lost together with the vault. Choose a location "
        "outside .diarist."
    )


# Compared case-insensitively: on a case-insensitive file system (macOS, Windows,
# most network shares) "Context.Key" is the vault's key.
_VAULT_FILE_NAMES = frozenset(
    name.casefold()
    for name in (
        {DATABASE_FILENAME, KEY_FILENAME, PENDING_KEY_FILENAME, LOCK_FILENAME}
        | {f"{DATABASE_FILENAME}{suffix}" for suffix in SIDECAR_SUFFIXES}
    )
)


# The folders that hold a vault's key and database: `.diarist` itself and
# the ones an interrupted init, restore or 1.0.0 restore leaves beside it. Other
# names that merely start with ".diarist" (an archive called
# `.diarist.zip`, say) are ordinary names.
_VAULT_FOLDER_PREFIXES = tuple(
    prefix.casefold()
    for name in (STORAGE_DIRNAME, OLD_STORAGE_DIRNAME)
    for prefix in (f"{name}.tmp-", f"{name}.previous-", f"{name}.restore-")
)

# Windows and macOS (by default) find a file under any letter case, so a
# backup typed as `vault.zip` must also find what one to `Vault.zip` left.
NAMES_IGNORE_CASE = fs.IS_WINDOWS or fs.IS_DARWIN


def _own_names(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE if NAMES_IGNORE_CASE else 0)


def _looks_like_vault(directory: Path) -> bool:
    has_key = any(
        os.path.lexists(directory / name) for name in (KEY_FILENAME, PENDING_KEY_FILENAME)
    )
    return has_key and os.path.lexists(directory / DATABASE_FILENAME)


def _is_vault_directory(directory: Path) -> bool:
    """A vault's own directory under any name: its database, its key and its lock file.

    An extracted backup holds a database and a key but no lock file, so a new
    archive may still be written beside it.
    """
    return _looks_like_vault(directory) and os.path.lexists(directory / LOCK_FILENAME)


def check_backup_destination(archive: Path, paths: VaultPaths) -> Path:
    """Refuse destinations inside any vault directory, however they are spelled."""
    candidate = Path(archive).expanduser()
    resolved = validate_archive_path(candidate)
    absolute = Path(os.path.abspath(candidate))
    for spelling in (absolute, resolved):
        for part in spelling.parts:
            folded = part.casefold()
            if folded in (STORAGE_DIRNAME, OLD_STORAGE_DIRNAME) or folded.startswith(
                _VAULT_FOLDER_PREFIXES
            ):
                raise _refuse_vault_destination(part)
    # Another project's vault can be reached under any name (a bind mount, a
    # network share): refuse anything inside a directory that is a vault, and
    # never replace a database, key or lock file in a folder that holds a
    # database and a key (an extracted backup, say). Writing a new archive
    # beside an extracted backup replaces nothing and stays allowed.
    for ancestor in (resolved.parent, *resolved.parent.parents):
        if ancestor.exists() and fs.same_file(ancestor, paths.storage):
            raise _refuse_vault_destination(ancestor.name)
        if _is_vault_directory(ancestor):
            raise _refuse_vault_destination(ancestor.name or str(ancestor))
    if resolved.name.casefold() in _VAULT_FILE_NAMES and _looks_like_vault(resolved.parent):
        raise _refuse_vault_destination(resolved.parent.name or str(resolved.parent))
    if os.path.lexists(resolved):
        if _has_other_links(resolved):
            raise LifecycleError(
                "Refusing to replace a backup destination that has other hard links; one of "
                "them could be a vault file"
            )
        for vault_file in (paths.db, paths.key, paths.pending_key):
            if vault_file.exists() and fs.same_file(resolved, vault_file):
                raise _refuse_vault_destination(vault_file.name)
    return resolved


def _has_other_links(destination: Path) -> bool:
    """Return whether ``destination`` has hard links besides its name and the tool's own."""
    if os.stat(destination).st_nlink <= 1:
        return False
    # Count the tool's own links first and look at the file again afterwards:
    # a backup that removes its temporary link in between lowers both numbers
    # instead of only the second.
    own = _links_in_own_workspaces(destination)
    return os.stat(destination).st_nlink - own > 1


def _links_in_own_workspaces(destination: Path) -> int:
    """Count the destination's names inside this destination's own backup workspaces.

    A backup killed after publishing its archive, before removing the
    temporary name, leaves the archive with a second link in its workspace
    (``.<name>.<hex>.tmp/<name>``). That link is the tool's own, not a vault
    file's; any other link still counts.
    """
    pattern = _own_names(rf"\.{re.escape(destination.name)}\.[0-9a-f]{{16}}\.tmp")
    count = 0
    try:
        entries = list(destination.parent.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if not pattern.fullmatch(entry.name):
            continue
        # A folder of that name that this user cannot search (another
        # account's, in a shared folder) holds none of this backup's links.
        try:
            if fs.is_link(entry) or not entry.is_dir():
                continue
            candidate = entry / destination.name
            if fs.is_link(candidate) or not candidate.is_file():
                continue
            if fs.same_file(candidate, destination):
                count += 1
        except OSError:
            continue
    return count


def _remove_stale_backup_temporaries(destination: Path) -> None:
    """Delete what a killed backup to the same destination left behind.

    A temporary archive contains the key, so it must not linger. Only names
    that a backup to this destination creates are considered, and only when
    they are ten minutes old and no running backup holds their lock: this
    release's workspace and snapshot folders, a temporary archive file from a
    development build (16 hex digits) and 1.0.0's temporary archive file
    (32 hex digits; 1.0.0 took no lock, so its age alone decides).
    """
    name = re.escape(destination.name)
    folders = _own_names(rf"\.{name}\.(?:[0-9a-f]{{16}}\.tmp|snapshot-[0-9a-f]{{32}})")
    files = _own_names(rf"\.{name}\.(?:[0-9a-f]{{16}}|[0-9a-f]{{32}})\.tmp")
    for entry in destination.parent.iterdir():
        try:
            if fs.is_link(entry):
                continue
            if folders.fullmatch(entry.name) and entry.is_dir():
                remove_if_abandoned(entry)
            elif files.fullmatch(entry.name) and entry.is_file() and _is_stale(entry):
                entry.unlink()
        except (OSError, DiaristError):
            continue


def _is_stale(path: Path) -> bool:
    return time.time() - path.lstat().st_mtime >= STALE_AFTER_SECONDS


_LEGACY_BACKUP_FOLDER = re.compile(r"agent-vault-backup-[a-z0-9_]{8}")


def _legacy_backup_folders(folder: Path) -> list[Path]:
    """Find the working folders that interrupted 1.0.0 backups left in ``folder``.

    1.0.0 wrote the database and key to ``agent-vault-backup-<8 characters>``
    beside the archive. The name does not say which archive it was for, so
    these are reported, not deleted.
    """
    found = []
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not _LEGACY_BACKUP_FOLDER.fullmatch(entry.name):
            continue
        try:
            if fs.is_link(entry) or not entry.is_dir() or not _is_stale(entry):
                continue
            if any(os.path.lexists(entry / item) for item in (DATABASE_FILENAME, KEY_FILENAME)):
                found.append(entry)
        except OSError:
            continue
    return found


def backup(root: Path, archive: Path, *, overwrite: bool = False) -> dict[str, Any]:
    """Create a verified backup archive containing the database and its key."""
    paths = vault_paths(root)
    destination = check_backup_destination(archive, paths)
    # What a killed backup to this path left holds the key: remove it first,
    # even if this backup then refuses to replace the archive.
    if destination.parent.is_dir():
        _remove_stale_backup_temporaries(destination)
    if os.path.lexists(destination) and not overwrite:
        raise LifecycleError(f"Backup archive already exists: {destination}")
    with open_vault(paths, write=False) as session:
        checked = check_session(session, strict_index=False)
        # Only now, as in 1.0.0: a backup that is refused creates no folders.
        try:
            destination.parent.mkdir(mode=fs.PRIVATE_DIR_MODE, parents=True, exist_ok=True)
        except OSError as exc:
            raise LifecycleError("Unable to create the backup destination directory") from exc
        scratch = make_locked_dir(
            destination.parent / f".{destination.name}.snapshot-{uuid.uuid4().hex}",
            lock_required=False,
        )
        try:
            snapshot = scratch / DATABASE_FILENAME
            snapshot_database(paths.db, snapshot)
            fs.durable_step("backup.snapshot-written")
            manifest = build_manifest(snapshot, session.master)
            write_archive(destination, snapshot, session.master, manifest, overwrite=overwrite)
        except (OSError, sqlite3.Error) as exc:
            raise LifecycleError("Unable to create backup archive") from exc
        finally:
            discard_locked_dir(scratch, best_effort=True)
    result: dict[str, Any] = {
        "status": "backed-up",
        "archive": str(destination),
        "memory_count": manifest["memory_count"],
        "project_id": manifest["project_id"],
        "format_version": manifest["version"],
        "warnings": list(checked["warnings"]),
    }
    if exposed_to_git(destination):
        result["warnings"].append(
            "The archive is inside a Git work tree and is not ignored. It contains the key: do "
            "not commit it; move it outside the repository or add it to .gitignore."
        )
    for leftover in _legacy_backup_folders(destination.parent):
        result["warnings"].append(
            f"An interrupted Agent-Vault 1.0.0 backup left {leftover}, which can hold a copy "
            "of the vault and its key. Delete it if no 1.0.0 backup is running."
        )
    return result


# --- Restore ------------------------------------------------------------------------


def _stage(source: Path, staging: Path, root: Path) -> dict[str, Any]:
    """Extract, check and verify an archive into ``staging``; migrate it to schema 2.0."""
    try:
        # One open file serves the directory check and zipfile, so the archive
        # cannot be replaced in between.
        with source.open("rb") as raw:
            check_central_directory(raw)
            with zipfile.ZipFile(raw) as bundle:
                infos = inspect_archive(bundle)
                declared = sum(info.file_size for info in infos.values())
                if fs.free_bytes(staging) < declared + FREE_SPACE_MARGIN:
                    raise LifecycleError("Not enough free space to restore this backup")
                manifest = parse_manifest(bundle.read(infos[MANIFEST_NAME]))
                db_digest, _ = stream_member(
                    bundle, infos[DATABASE_FILENAME], staging / DATABASE_FILENAME
                )
                key_digest, _ = stream_member(bundle, infos[KEY_FILENAME], staging / KEY_FILENAME)
    except DiaristError:
        raise
    except ARCHIVE_ERRORS as exc:
        raise LifecycleError("Backup archive is invalid or damaged") from exc
    except OSError as exc:
        raise LifecycleError("Backup archive could not be read") from exc
    if db_digest != manifest["database_sha256"] or key_digest != manifest["key_sha256"]:
        raise LifecycleError("Backup manifest does not match staged repository content")
    master = load_key(staging / KEY_FILENAME)
    try:
        summary = summarize_database(staging / DATABASE_FILENAME, master)
    except RepositoryError as exc:
        raise LifecycleError(
            f"Database or encrypted payload failed integrity verification: {exc}"
        ) from exc
    expected = (manifest["project_id"], manifest["schema_version"], manifest["memory_count"])
    if (summary.project_id, summary.schema_version, summary.memory_count) != expected or (
        manifest.get("key_id") not in (None, summary.key_id)
    ):
        raise LifecycleError("Backup manifest does not match staged repository content")
    migrate_database(staging / DATABASE_FILENAME, master, root_path=str(root))
    with db.connect(staging / DATABASE_FILENAME) as connection:
        db.set_rollback_journal(connection)
        with db.transaction(connection):
            connection.execute("UPDATE project SET root_path = ? WHERE id = 1", (str(root),))
        _verify_staged(connection, master, staging, root, manifest)
    fs.harden_file(staging / DATABASE_FILENAME)
    return manifest


def _verify_staged(
    connection: sqlite3.Connection,
    master: bytes,
    staging: Path,
    root: Path,
    manifest: dict[str, Any],
) -> None:
    """Run every check ``verify`` runs, on the staged copy, before anything is switched.

    The search index and sort keys are derived from the authenticated payloads,
    so they are recomputed rather than trusted; everything else must verify.
    """
    try:
        version = schema.check_supported(schema.read_version(connection))
        schema.check_shape(connection, version)
        keys = derive_keys(master)  # summarize_database already matched it to key_id
        session = Session(
            VaultPaths(root),
            connection,
            version,
            True,
            master,
            staging / KEY_FILENAME,
            keys,
            read_project(connection),
        )
        _rebuild_index(session)
        count, _ = check_contents(session)
    except DiaristError as exc:
        raise LifecycleError(
            f"Backup archive failed verification, so nothing was changed: {exc}"
        ) from exc
    if count != manifest["memory_count"]:
        raise LifecycleError(
            "Backup archive failed verification, so nothing was changed: the restored memory "
            "count does not match the manifest"
        )


def _preserve_current(paths: VaultPaths) -> tuple[str | None, str | None]:
    """Keep the vault being replaced; return where its data and any 1.0.0 leftovers went.

    The leftovers of an interrupted 1.0.0 rotation belong to the vault being
    replaced: they are moved into ``backups/`` so that they can never be
    resolved against the restored database.
    """
    preserved = _preserve_database(paths)
    leftovers = move_aside_legacy_rotations(paths, "pre-restore")
    return preserved, (str(leftovers) if leftovers is not None else None)


def _preserve_database(paths: VaultPaths) -> str | None:
    """A verified backup of the vault being replaced, or a raw copy if it is damaged."""
    try:
        with db.connect(paths.db, read_only=True) as connection:
            version = schema.check_supported(schema.read_version(connection))
            if version == schema.CURRENT_VERSION:
                master, _ = resolve_key(paths, stored_key_id(connection))
            else:
                master = load_key(paths.key)
        return str(write_internal_backup(paths, master, "pre-restore"))
    except (DiaristError, OSError, sqlite3.Error):
        pass
    surviving = []
    for path in (
        paths.db,
        paths.key,
        paths.pending_key,
        *(Path(f"{paths.db}{s}") for s in SIDECAR_SUFFIXES),
    ):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        fs.reject_link(path, "pre-restore vault file")
        if not stat.S_ISREG(info.st_mode):
            raise LifecycleError("Cannot preserve a non-regular vault file before restore")
        surviving.append(path)
    if not surviving:
        return None
    fs.make_private_dir(paths.backups, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw = paths.backups / f"pre-restore-unverified-{stamp}-{uuid.uuid4().hex[:8]}"
    fs.make_private_dir(raw)
    for path in surviving:
        with path.open("rb") as src, os.fdopen(fs.create_private_fd(raw / path.name), "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            fs.fsync_fd(dst.fileno())
    fs.fsync_dir(raw)
    fs.fsync_dir(paths.backups)
    fs.fsync_dir(paths.storage)
    return str(raw)


def _release_sidecars(paths: VaultPaths) -> None:
    """Make sure no journal or WAL of the old database can pair with the new one."""
    sidecars = [Path(f"{paths.db}{suffix}") for suffix in SIDECAR_SUFFIXES]
    if any(path.exists() for path in sidecars):
        try:
            with db.connect(paths.db) as connection:
                db.set_rollback_journal(connection)
        except DiaristError:
            pass
    for path in sidecars:
        if path.exists():
            path.unlink()
    fs.fsync_dir(paths.storage)


def _restore_new(paths: VaultPaths, source: Path) -> dict[str, Any]:
    refuse_legacy_leftovers(paths.root)
    temporary: Path | None = make_root_temp_dir(paths.root)
    try:
        assert temporary is not None
        manifest = _stage(source, temporary, paths.root)
        fs.durable_step("restore.staged")
        install_root_temp_dir(temporary, paths)
        temporary = None
    finally:
        if temporary is not None:
            # Best effort, so a cleanup error never hides why the restore
            # failed; the next command removes an abandoned directory.
            discard_root_temp_dir(temporary, best_effort=True)
    return manifest


def _restore_over(paths: VaultPaths, source: Path) -> tuple[dict[str, Any], str | None, str | None]:
    with VaultLock(paths.storage, exclusive=True):
        protect_storage(paths)
        try:
            recover(paths)
        except DiaristError:
            pass  # The vault being replaced may be damaged; it is preserved below.
        staging = paths.storage / f"{STAGING_PREFIX}{uuid.uuid4().hex}"
        fs.make_private_dir(staging)
        try:
            manifest = _stage(source, staging, paths.root)
            fs.durable_step("restore.staged")
            preserved, leftovers = _preserve_current(paths)
            fs.durable_step("restore.preserved")
            fs.write_atomic(paths.pending_key, load_key(staging / KEY_FILENAME))
            fs.durable_step("restore.pending-key-written")
            _release_sidecars(paths)
            fs.replace_durably(staging / DATABASE_FILENAME, paths.db)
            fs.durable_step("restore.database-switched")
            fs.replace_durably(paths.pending_key, paths.key)
            fs.durable_step("restore.key-installed")
        finally:
            # Best effort: after the switch the restore has happened and must
            # be reported as such. A staging directory left here is inside the
            # vault directory, ignored by Git, and removed by the next writer.
            try:
                fs.remove_tree(staging)
            except OSError:
                pass
    return manifest, preserved, leftovers


def restore(root: Path, archive: Path, *, overwrite: bool = False) -> dict[str, Any]:
    """Verify an archive completely, then install it with one atomic switch."""
    root = normalize_root(root, must_exist=False)
    paths = vault_paths(root, must_exist=False)
    source = validate_archive_path(archive)
    if not source.is_file():
        raise LifecycleError(f"Backup archive does not exist: {source}")
    if fs.is_link(paths.storage):
        raise LifecycleError("Restore destination storage path must not be a symlink")
    if not root.exists():
        try:
            root.mkdir(mode=0o755)
        except OSError as exc:
            raise LifecycleError("Unable to create the restore destination directory") from exc
    preserved: str | None = None
    leftovers: str | None = None
    if paths.storage.exists():
        if not overwrite:
            raise LifecycleError("Repository already exists; use --force to replace it")
        manifest, preserved, leftovers = _restore_over(paths, source)
    else:
        manifest = _restore_new(paths, source)
    # Every check ran on the staged copy before the switch (_verify_staged).
    # Re-checking afterwards would only race with agents that write to the
    # restored vault, and a failure then would hide where the replaced vault
    # was saved.
    result: dict[str, Any] = {
        "status": "restored",
        "archive": str(source),
        "memory_count": manifest["memory_count"],
        "project_id": manifest["project_id"],
    }
    if preserved is not None:
        result["previous_vault_backup"] = preserved
    if leftovers is not None:
        result["previous_vault_leftovers"] = leftovers
    return result


# --- Rotation and deletion ---------------------------------------------------------


def rotate_key(root: Path) -> dict[str, Any]:
    """Re-encrypt every memory under a new key, switching keys in one commit."""
    with open_vault(root, write=True) as session:
        try:
            check_session(session)
        except (DiaristError, ValueError) as exc:
            raise LifecycleError(
                "Key rotation failed; the original key and payloads were preserved"
            ) from exc
        paths = session.paths
        connection = session.connection
        new_master = generate_key()
        new_keys = derive_keys(new_master)
        fs.write_atomic(paths.pending_key, new_master)
        fs.durable_step("rotate.pending-key-written")
        count = 0
        try:
            with db.transaction(connection):
                ids = [row[0] for row in connection.execute("SELECT id FROM memories")]
                for memory_id in ids:
                    row = connection.execute(
                        "SELECT id, payload FROM memories WHERE id = ?", (memory_id,)
                    ).fetchone()
                    memory = session.decode(row)
                    connection.execute(
                        "UPDATE memories SET payload = ?, kind_token = ? WHERE id = ?",
                        (
                            encode_payload(new_keys, memory),
                            index_token(new_keys.index_key, "kind", memory.kind),
                            memory.id,
                        ),
                    )
                    connection.execute("DELETE FROM memory_tags WHERE memory_id = ?", (memory.id,))
                    insert_tags(connection, new_keys, memory)
                    count += 1
                connection.execute(
                    "UPDATE metadata SET value = ? WHERE key = 'key_id'", (new_keys.key_id,)
                )
        except BaseException:
            # The exception may have arrived after COMMIT (Ctrl+C during the
            # commit's fsync), so it says nothing about which key the database
            # needs. Let the database decide: discard the pending key if the
            # transaction rolled back, install it if the commit happened.
            try:
                finalize_pending_key(paths)
            except Exception:  # noqa: BLE001 - the next writer recovers instead
                pass
            raise
        fs.durable_step("rotate.committed")
        for row in connection.execute("SELECT id, payload FROM memories"):
            decode_row(row, master=new_master, keys=new_keys)
        fs.replace_durably(paths.pending_key, paths.key)
        fs.durable_step("rotate.key-installed")
    return {"status": "rotated", "memory_count": count}


def forget(root: Path, memory_id: str) -> dict[str, Any]:
    """Delete one memory and its index rows, overwriting the freed database space.

    A 1.0.0 vault is not upgraded first: the upgrade refuses while any memory
    fails to decrypt, and removing such a memory is what ``forget`` is for.
    """
    memory_id = validate_memory_id(memory_id)
    with open_vault(root, write=True, migrate=False) as session:
        connection = session.connection
        if (
            connection.execute("SELECT 1 FROM memories WHERE id = ?", (memory_id,)).fetchone()
            is None
        ):
            raise LifecycleError(f"No memory with id {memory_id} exists in this vault")
        with db.transaction(connection):
            if schema.table_exists(connection, "memory_tags"):
                connection.execute("DELETE FROM memory_tags WHERE memory_id = ?", (memory_id,))
            connection.execute("DELETE FROM memories WHERE id = ?", (memory_id,))
        fs.durable_step("forget.committed")
        remaining = count_memories(session)
        backups = [path.name for path in automatic_backups(session.paths)]
    return {
        "status": "forgotten",
        "id": memory_id,
        "memory_count": remaining,
        "automatic_backups": backups,
        "note": (
            "Removed from the live database; freed pages are overwritten with zeros. Backups "
            "made earlier (including automatic backups listed here) still contain it, and on "
            "SSDs or copy-on-write file systems old copies may remain physically until the "
            "storage reuses them."
        ),
    }
