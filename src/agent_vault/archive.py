"""Backup archives: one format contract shared by ``backup`` and ``restore``.

An archive is a ZIP file with exactly three members: ``manifest.json``,
``context.db`` and ``context.key``. The same function,
:func:`check_member`, decides whether a member is acceptable for both the
writer and the reader, and every archive is re-read with the reader's
validation before ``backup`` publishes it. A backup that ``restore`` would
reject is therefore never published.

Limits: the database member may be up to 4 GiB, the key 1 KiB and the manifest
64 KiB. Members are streamed in 1 MiB chunks, never held in memory, and the
declared sizes, CRC-32 and SHA-256 digests are all checked while streaming.
A member whose declared size exceeds 1000 times its compressed size is
refused (DEFLATE cannot legitimately exceed about 1032:1, so such a header is
forged); the writer stores a member uncompressed if compression would ever
exceed that ratio. Disk use during restore is bounded by the declared sizes,
which are checked against free space before anything is extracted.

Format versions: ``1`` is what Agent-Vault 1.0.0 wrote (schema 1.x
databases); ``2`` carries a schema 2.0 database and its key fingerprint.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import sys
import time
import zipfile
import zlib
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, db, fs, schema
from .crypto import derive_keys
from .errors import AgentVaultError, LifecycleError, RepositoryError
from .models import utc_now
from .validation import validate_timestamp
from .vault import (
    DATABASE_FILENAME,
    KEY_FILENAME,
    VaultPaths,
    decode_legacy_row,
    decode_row,
    legacy_rows,
    read_project,
    stored_key_id,
)

ARCHIVE_FORMAT = "agent-vault-backup"
LEGACY_ARCHIVE_VERSION = "1"
ARCHIVE_VERSION = "2"
MANIFEST_NAME = "manifest.json"
MEMBERS = (MANIFEST_NAME, DATABASE_FILENAME, KEY_FILENAME)
MAX_MEMBER_BYTES = {
    MANIFEST_NAME: 64 * 1024,
    DATABASE_FILENAME: 4 * 1024**3,
    KEY_FILENAME: 1024,
}
MAX_TOTAL_BYTES = sum(MAX_MEMBER_BYTES.values())
MAX_COMPRESSION_RATIO = 1000
CHUNK_BYTES = 1024 * 1024
FREE_SPACE_MARGIN = 16 * 1024 * 1024
_ALLOWED_COMPRESSION = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
_HEX = set("0123456789abcdef")

# Exceptions the zipfile/zlib stack raises for damaged or hostile archives.
ARCHIVE_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    RuntimeError,
    NotImplementedError,
    ValueError,
    OverflowError,
    KeyError,
)


class CompressionRatioError(LifecycleError):
    """A member's declared size exceeds the allowed multiple of its compressed size."""


def check_member(name: str, file_size: int, compress_size: int, compress_type: int) -> None:
    """The size and compression contract for one archive member (writer and reader)."""
    if name not in MAX_MEMBER_BYTES:
        raise LifecycleError("Backup archive contains unexpected, duplicate, or missing files")
    if compress_type not in _ALLOWED_COMPRESSION:
        raise LifecycleError("Backup archive uses an unsupported compression method")
    if file_size > MAX_MEMBER_BYTES[name]:
        raise LifecycleError(
            f"Backup archive member {name} is larger than the supported "
            f"{MAX_MEMBER_BYTES[name]} bytes"
        )
    if compress_size <= 0:
        raise LifecycleError("Backup archive contains an unsafe member")
    if file_size > compress_size * MAX_COMPRESSION_RATIO:
        raise CompressionRatioError("Backup archive contains an unsafe member (compression ratio)")


def inspect_archive(bundle: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    """Validate the archive directory: names, types, flags and sizes."""
    infos = bundle.infolist()
    names = [info.filename for info in infos]
    if len(names) != len(set(names)) or set(names) != set(MEMBERS):
        raise LifecycleError("Backup archive contains unexpected, duplicate, or missing files")
    total = 0
    for info in infos:
        mode = (info.external_attr >> 16) & 0o170000
        if info.is_dir() or (mode and mode != stat.S_IFREG):
            raise LifecycleError("Backup archive contains an unsafe member")
        if info.flag_bits & 0x1:
            raise LifecycleError(
                "Backup archive is encrypted or password-protected; Agent-Vault archives never are"
            )
        check_member(info.filename, info.file_size, info.compress_size, info.compress_type)
        total += info.file_size
    if total > MAX_TOTAL_BYTES:
        raise LifecycleError("Backup archive is too large")
    return {info.filename: info for info in infos}


def stream_member(
    bundle: zipfile.ZipFile, info: zipfile.ZipInfo, destination: Path | None
) -> tuple[str, int]:
    """Stream one member (optionally to a new private file); return SHA-256 and size."""
    digest = hashlib.sha256()
    size = 0
    fd = None
    if destination is not None:
        fd = os.open(
            destination,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            fs.PRIVATE_FILE_MODE,
        )
    try:
        with bundle.open(info) as member:
            # zipfile never yields more than the declared size and checks the
            # CRC-32 at the end; a shorter stream is caught below.
            while chunk := member.read(CHUNK_BYTES):
                size += len(chunk)
                digest.update(chunk)
                if fd is not None:
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(fd, view) :]
        if size != info.file_size:
            raise LifecycleError("Backup archive member size is inconsistent")
        if fd is not None:
            fs.fsync_fd(fd)
    finally:
        if fd is not None:
            os.close(fd)
    if destination is not None:
        fs.harden_file(destination)
    return digest.hexdigest(), size


def _require_text(manifest: dict[str, Any], field: str) -> str:
    value = manifest.get(field)
    if not isinstance(value, str) or not value:
        raise LifecycleError("Backup manifest is missing required integrity metadata")
    return value


def parse_manifest(data: bytes) -> dict[str, Any]:
    """Parse and validate ``manifest.json`` (format versions 1 and 2)."""
    try:
        manifest = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LifecycleError("Backup manifest is invalid") from exc
    if not isinstance(manifest, dict):
        raise LifecycleError("Backup manifest must be a JSON object")
    if manifest.get("format") != ARCHIVE_FORMAT or manifest.get("version") not in {
        LEGACY_ARCHIVE_VERSION,
        ARCHIVE_VERSION,
    }:
        raise LifecycleError("Unsupported Agent-Vault backup format")
    for field in ("project_id", "schema_version", "database_sha256", "key_sha256"):
        _require_text(manifest, field)
    count = manifest.get("memory_count")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise LifecycleError("Backup manifest memory count is invalid")
    created_at = manifest.get("created_at")
    if not isinstance(created_at, str):
        raise LifecycleError("Backup manifest timestamp is invalid")
    try:
        validate_timestamp(created_at, "backup created_at")
    except AgentVaultError as exc:
        raise LifecycleError("Backup manifest timestamp is invalid") from exc
    for name in ("database_sha256", "key_sha256"):
        digest = manifest[name]
        if len(digest) != 64 or not set(digest) <= _HEX:
            raise LifecycleError("Backup manifest integrity metadata is invalid")
    try:
        version = schema.parse_version(manifest["schema_version"])
    except RepositoryError as exc:
        raise LifecycleError("Backup manifest schema version is invalid") from exc
    if manifest["version"] == ARCHIVE_VERSION:
        key_id = _require_text(manifest, "key_id")
        if len(key_id) != 32 or not set(key_id) <= _HEX or version != schema.CURRENT_VERSION:
            raise LifecycleError("Backup manifest integrity metadata is invalid")
    elif version not in schema.LEGACY_VERSIONS:
        raise LifecycleError("Backup manifest schema version does not match its format")
    return manifest


@dataclass(frozen=True)
class DatabaseSummary:
    project_id: str
    schema_version: str
    memory_count: int
    key_id: str | None


def summarize_database(path: Path, master: bytes) -> DatabaseSummary:
    """Fully verify a database/key pair (every payload) and summarize it."""
    with db.connect(path, read_only=True) as connection:
        if db.integrity_problems(connection):
            raise LifecycleError("Database failed integrity verification")
        version = schema.check_supported(schema.read_version(connection))
        schema.check_shape(connection, version)
        project = read_project(connection)
        if version == schema.CURRENT_VERSION:
            keys = derive_keys(master)
            if stored_key_id(connection) != keys.key_id:
                raise LifecycleError("The key does not belong to this database")
            count = 0
            for row in connection.execute("SELECT id, created_at, payload FROM memories"):
                memory = decode_row(row, master=master, keys=keys)
                if memory.created_at != row["created_at"]:
                    raise LifecycleError(f"Memory {memory.id} timestamp is inconsistent")
                count += 1
            key_id: str | None = keys.key_id
        else:
            count = 0
            for row in legacy_rows(connection):
                decode_legacy_row(row, master)
                count += 1
            key_id = None
    return DatabaseSummary(project["project_id"], schema.format_version(version), count, key_id)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_database(source: Path, destination: Path) -> None:
    """Copy a consistent snapshot of ``source`` with SQLite's online backup API."""
    with db.connect(source, read_only=True) as connection:
        with closing(sqlite3.connect(destination)) as target:
            connection.backup(target)
    fs.harden_file(destination)


def build_manifest(snapshot: Path, master: bytes) -> dict[str, Any]:
    summary = summarize_database(snapshot, master)
    manifest: dict[str, Any] = {
        "format": ARCHIVE_FORMAT,
        "version": LEGACY_ARCHIVE_VERSION if summary.key_id is None else ARCHIVE_VERSION,
        "created_at": utc_now(),
        "agent_vault_version": __version__,
        "project_id": summary.project_id,
        "schema_version": summary.schema_version,
        "memory_count": summary.memory_count,
        "database_sha256": sha256_file(snapshot),
        "database_size": snapshot.stat().st_size,
        "key_sha256": hashlib.sha256(master).hexdigest(),
    }
    if summary.key_id is not None:
        manifest["key_id"] = summary.key_id
    return manifest


def _member_info(name: str, compress_type: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=time.gmtime()[:6])
    info.external_attr = (stat.S_IFREG | fs.PRIVATE_FILE_MODE) << 16
    info.compress_type = compress_type
    return info


def _write_zip(
    path: Path, snapshot: Path, master: bytes, manifest: dict[str, Any], db_compression: int
) -> None:
    fd = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        fs.PRIVATE_FILE_MODE,
    )
    with os.fdopen(fd, "wb") as handle:
        if sys.platform == "win32":  # pragma: windows-only
            from . import _winsec

            _winsec.protect_file(path)
        else:  # pragma: posix-only
            os.fchmod(handle.fileno(), fs.PRIVATE_FILE_MODE)
        with zipfile.ZipFile(handle, "w", allowZip64=True) as bundle:
            manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
            bundle.writestr(_member_info(MANIFEST_NAME, zipfile.ZIP_DEFLATED), manifest_bytes)
            with (
                snapshot.open("rb") as source,
                bundle.open(
                    _member_info(DATABASE_FILENAME, db_compression), "w", force_zip64=True
                ) as target,
            ):
                while chunk := source.read(CHUNK_BYTES):
                    target.write(chunk)
            bundle.writestr(_member_info(KEY_FILENAME, zipfile.ZIP_DEFLATED), master)
        handle.flush()
        fs.fsync_fd(handle.fileno())


def verify_archive(path: Path, manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    """Re-read an archive exactly as ``restore`` would, without extracting it."""
    try:
        with zipfile.ZipFile(path) as bundle:
            infos = inspect_archive(bundle)
            found = parse_manifest(bundle.read(infos[MANIFEST_NAME]))
            db_digest, _ = stream_member(bundle, infos[DATABASE_FILENAME], None)
            key_digest, _ = stream_member(bundle, infos[KEY_FILENAME], None)
    except AgentVaultError:
        raise
    except ARCHIVE_ERRORS as exc:
        raise LifecycleError("Backup archive is invalid or damaged") from exc
    except OSError as exc:
        raise LifecycleError("Backup archive could not be read") from exc
    if db_digest != found["database_sha256"] or key_digest != found["key_sha256"]:
        raise LifecycleError("Backup archive content does not match its manifest")
    if manifest is not None and found != manifest:
        raise LifecycleError("Backup archive manifest was not written correctly")
    return found


def _publish(
    destination: Path,
    snapshot: Path,
    master: bytes,
    manifest: dict[str, Any],
    *,
    overwrite: bool,
    compression: int,
) -> None:
    temporary = fs.temporary_sibling(destination)
    try:
        _write_zip(temporary, snapshot, master, manifest, compression)
        fs.durable_step("backup.archive-written")
        verify_archive(temporary, manifest)
        if not overwrite and os.path.lexists(destination):
            raise LifecycleError(f"Backup archive already exists: {destination}")
        fs.replace_durably(temporary, destination)
        fs.durable_step("backup.published")
    finally:
        if temporary.exists():
            temporary.unlink()


def write_archive(
    destination: Path, snapshot: Path, master: bytes, manifest: dict[str, Any], *, overwrite: bool
) -> None:
    """Write, verify with the restore-side checks, and atomically publish an archive.

    If compressing the database would exceed the ratio that ``restore``
    accepts, the database is stored uncompressed instead, so the published
    archive always satisfies the shared contract.
    """
    size = snapshot.stat().st_size
    check_member(DATABASE_FILENAME, size, max(size, 1), zipfile.ZIP_STORED)
    if fs.free_bytes(destination.parent) < size + FREE_SPACE_MARGIN:
        raise LifecycleError("Not enough free space at the backup destination")
    try:
        _publish(
            destination,
            snapshot,
            master,
            manifest,
            overwrite=overwrite,
            compression=zipfile.ZIP_DEFLATED,
        )
    except CompressionRatioError:
        _publish(
            destination,
            snapshot,
            master,
            manifest,
            overwrite=overwrite,
            compression=zipfile.ZIP_STORED,
        )


def write_internal_backup(paths: VaultPaths, master: bytes, reason: str) -> Path:
    """Write a verified automatic backup into ``.agentvault/backups`` (lock held)."""
    fs.make_private_dir(paths.backups, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = paths.backups / f"{reason}-{stamp}.zip"
    counter = 1
    while os.path.lexists(destination):
        counter += 1
        destination = paths.backups / f"{reason}-{stamp}-{counter}.zip"
    scratch = paths.storage / f".staging-snapshot-{os.urandom(8).hex()}"
    fs.make_private_dir(scratch)
    try:
        snapshot = scratch / DATABASE_FILENAME
        snapshot_database(paths.db, snapshot)
        manifest = build_manifest(snapshot, master)
        write_archive(destination, snapshot, master, manifest, overwrite=False)
    finally:
        fs.remove_tree(scratch)
    return destination
