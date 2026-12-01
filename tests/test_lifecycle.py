"""Status, verify, backup, restore and rotation (ported from test_agent_sync.py)."""

from __future__ import annotations

import json
import shutil
import sqlite3
import stat
import zipfile
from pathlib import Path

import pytest

import agent_vault.lifecycle as lifecycle_module
from agent_vault import archive as archive_module
from agent_vault import db, fs
from agent_vault.errors import (
    AgentVaultError,
    LifecycleError,
    RecoveryRequiredError,
    RepositoryError,
)
from agent_vault.lifecycle import backup, migrate, restore, rotate_key, status, verify
from agent_vault.storage import (
    add_memory,
    database_path,
    ensure_initialized,
    fetch_state,
    initialize,
    key_path,
)
from agent_vault.validation import ValidationError
from tests.conftest import insert_raw_memory, make_memory, sql
from tests.helpers import IS_WINDOWS, copy_fixture, fixture_info, restrict_tree

posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX symlinks/permissions")


def test_lifecycle_status_verify_backup_restore_and_rotation(tmp_path: Path, project: Path) -> None:
    add_memory(project, make_memory("lifecycle", content="keep me"))
    assert status(project)["memory_count"] == 1
    assert verify(project)["status"] == "ok"
    archive = tmp_path / "agent-vault-test-backup.zip"
    result = backup(project, archive)
    assert result["memory_count"] == 1
    before = key_path(project).read_bytes()
    assert rotate_key(project)["status"] == "rotated"
    assert key_path(project).read_bytes() != before
    assert fetch_state(project).memories[0].content == "keep me"
    restored = tmp_path / "restored-project"
    restored.mkdir()
    assert restore(restored, archive)["status"] == "restored"
    assert fetch_state(restored).memories[0].content == "keep me"


def test_backup_refuses_overwrite_and_restore_requires_force(tmp_path: Path, project: Path) -> None:
    archive = tmp_path / "backup.zip"
    backup(project, archive)
    with pytest.raises(LifecycleError, match="already exists"):
        backup(project, archive)
    with pytest.raises(LifecycleError, match="already exists"):
        restore(project, archive)
    backup(project, archive, overwrite=True)


def test_malformed_backup_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../escape", "bad")
    with pytest.raises(LifecycleError):
        restore(tmp_path / "restore", archive)


def test_verify_detects_database_corruption(project: Path) -> None:
    with sqlite3.connect(database_path(project)) as connection:
        connection.execute("PRAGMA writable_schema = ON")
        connection.execute(
            "UPDATE sqlite_master SET sql = 'corrupt' WHERE type = 'table' AND name = 'project'"
        )
    connection.close()
    with pytest.raises((RepositoryError, LifecycleError)):
        verify(project)


def test_lifecycle_status_partial_and_unsafe_paths(tmp_path: Path) -> None:
    partial = tmp_path / "partial"
    (partial / ".agentvault").mkdir(parents=True)
    assert status(partial)["initialized"] is False
    bad = tmp_path / "bad"
    bad.write_text("not a directory")
    with pytest.raises(ValidationError, match="existing directory"):
        status(bad)


def test_verify_detects_invalid_timestamp(project: Path) -> None:
    # 1.0.0 raised ValidationError from deep inside verify; the project row is
    # now validated when the vault is opened and reported as RepositoryError.
    sql(project, "UPDATE project SET created_at = 'invalid' WHERE id = 1")
    with pytest.raises((RepositoryError, ValidationError), match="invalid|timestamp"):
        verify(project)


def test_backup_missing_and_unsafe_archive_paths(tmp_path: Path, project: Path) -> None:
    with pytest.raises(LifecycleError, match="Backup archive"):
        restore(project.parent / "new", project / "missing.zip")
    target = tmp_path / "target-dir"
    target.mkdir()
    with pytest.raises(ValidationError, match="regular file"):
        backup(project, target)


def test_lifecycle_defensive_branches(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = project / "empty"
    empty.mkdir()
    assert status(empty)["initialized"] is False
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    with monkeypatch.context() as context:
        context.setattr(
            lifecycle_module,
            "migrate_locked",
            lambda paths: (_ for _ in ()).throw(
                RepositoryError("Schema migration failed; no changes were committed: x")
            ),
        )
        with pytest.raises(LifecycleError, match="migration failed"):
            migrate(legacy)
    with monkeypatch.context() as context:
        context.setattr(
            lifecycle_module,
            "snapshot_database",
            lambda *a: (_ for _ in ()).throw(OSError("simulated")),
        )
        with pytest.raises(LifecycleError, match="backup"):
            backup(project, tmp_path / "backup.zip")
    assert not (tmp_path / "backup.zip").exists()
    assert not [path for path in tmp_path.iterdir() if "snapshot" in path.name]
    invalid_zip = tmp_path / "invalid.zip"
    invalid_zip.write_bytes(b"not a zip")
    with pytest.raises(LifecycleError, match="invalid"):
        restore(tmp_path / "new-target", invalid_zip)


def test_lifecycle_integrity_result_branches(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as context:
        context.setattr(db, "integrity_problems", lambda connection: ["simulated"])
        with pytest.raises(LifecycleError, match="integrity"):
            verify(project)
    sql(project, "DELETE FROM project")
    with pytest.raises(RepositoryError, match="metadata"):
        verify(project)


def test_rotate_key_reports_corrupt_ciphertext(project: Path) -> None:
    insert_raw_memory(project, "broken", b"broken")
    before = key_path(project).read_bytes()
    with pytest.raises(LifecycleError, match="rotation failed"):
        rotate_key(project)
    assert key_path(project).read_bytes() == before
    assert not (project / ".agentvault" / "context.key.pending").exists()


def test_restore_force_replaces_existing_repository(tmp_path: Path) -> None:
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.mkdir()
    destination.mkdir()
    initialize(source, "Source")
    initialize(destination, "Destination")
    archive = tmp_path / "force.zip"
    backup(source, archive)
    result = restore(destination, archive, overwrite=True)
    assert result["status"] == "restored"
    assert fetch_state(destination).project["name"] == "Source"
    # The replaced vault is kept as a verified automatic backup.
    kept = Path(result["previous_vault_backup"])
    assert kept.is_file()
    replaced = tmp_path / "replaced"
    replaced.mkdir()
    restore(replaced, kept)
    assert fetch_state(replaced).project["name"] == "Destination"


def _rewrite(source: Path, target: Path, change: object) -> None:
    with (
        zipfile.ZipFile(source) as bundle,
        zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as output,
    ):
        for info in bundle.infolist():
            data = bundle.read(info.filename)
            if info.filename == "manifest.json":
                manifest = json.loads(data)
                change(manifest)  # type: ignore[operator]
                data = json.dumps(manifest).encode()
            output.writestr(info.filename, data)


def test_restore_rejects_unsupported_manifest(tmp_path: Path, project: Path) -> None:
    archive = tmp_path / "manifest.zip"
    backup(project, archive)
    rewritten = tmp_path / "rewritten.zip"
    _rewrite(archive, rewritten, lambda manifest: manifest.update(version="999"))
    with pytest.raises(LifecycleError, match="Unsupported"):
        restore(tmp_path / "manifest-target", rewritten)


def test_lifecycle_integrity_database_and_symlink_errors(tmp_path: Path, project: Path) -> None:
    sql(project, "UPDATE metadata SET value = '9.0' WHERE key = 'schema_version'")
    with pytest.raises(RepositoryError, match="newer"):
        verify(project)
    sql(project, "UPDATE metadata SET value = '2.0' WHERE key = 'schema_version'")
    assert verify(project)["status"] == "ok"
    database_path(project).write_bytes(b"garbage" * 1000)
    with pytest.raises(RepositoryError):
        verify(project)
    if IS_WINDOWS:
        return
    other = tmp_path / "linked"
    other.mkdir()
    (other / ".agentvault").symlink_to(project / ".agentvault", target_is_directory=True)
    with pytest.raises(RepositoryError, match="safe directory"):
        verify(other)


def test_lifecycle_status_rejects_unsafe_storage_path(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / ".agentvault").write_text("bad")
    with pytest.raises(LifecycleError, match="safe directory"):
        status(root)


def test_interrupted_rotation_prepared_state_is_recovered(project: Path) -> None:
    """A 1.0.0 'prepared' journal whose copies are complete, with the live files gone."""
    add_memory(project, make_memory("recover"))
    legacy = project.parent / "legacy"
    copy_fixture("schema-1.1", legacy)
    storage = legacy / ".agentvault"
    journal = storage / ".rotation-interrupted"
    journal.mkdir(mode=0o700)
    shutil.copy2(storage / "context.db", journal / "old.db")
    shutil.copy2(storage / "context.key", journal / "old.key")
    (journal / "journal.json").write_text(json.dumps({"state": "prepared", "memory_count": 1}))
    restrict_tree(journal)
    (storage / "context.db").unlink()
    (storage / "context.key").unlink()
    ensure_initialized(legacy)
    assert len(fetch_state(legacy).memories) == len(fixture_info("schema-1.1")["fetch"]["memories"])
    assert not journal.exists()


def test_invalid_rotation_journal_fails_closed(project: Path) -> None:
    """M3: 1.0.0 refused every command forever when a journal was unreadable.

    Recovery no longer trusts the journal. The live vault verifies, so the
    leftover directory is removed and the vault keeps working; nothing in the
    live vault changes.
    """
    add_memory(project, make_memory("kept"))
    before = database_path(project).read_bytes()
    journal = project / ".agentvault" / ".rotation-invalid"
    journal.mkdir(mode=0o700)
    (journal / "journal.json").write_text("{}", encoding="utf-8")
    ensure_initialized(project)
    assert not journal.exists()
    assert database_path(project).read_bytes() == before
    assert [memory.id for memory in fetch_state(project).memories] == ["kept"]


def test_archive_rejects_traversal_and_duplicate_members(tmp_path: Path, project: Path) -> None:
    archive = tmp_path / "valid.zip"
    backup(project, archive)
    traversal = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal, "w") as bundle:
        bundle.writestr("../escape", b"bad")
        bundle.writestr("manifest.json", b"{}")
        bundle.writestr("context.db", b"bad")
        bundle.writestr("context.key", b"bad")
    with pytest.raises(LifecycleError, match="unexpected"):
        restore(tmp_path / "traversal-target", traversal)
    duplicate = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(duplicate, "w") as target:
        for info in source.infolist():
            target.writestr(info, source.read(info.filename))
        with pytest.warns(UserWarning, match="Duplicate name"):
            target.writestr("manifest.json", source.read("manifest.json"))
    with pytest.raises(LifecycleError, match="duplicate"):
        restore(tmp_path / "duplicate-target", duplicate)


def test_lifecycle_helper_failure_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(OSError):
        archive_module.sha256_file(tmp_path / "missing")
    if not IS_WINDOWS:
        (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(ValidationError, match="storage directory"):
            fs.make_private_dir(tmp_path / "link")
    target = tmp_path / "journal.json"
    with monkeypatch.context() as context:
        context.setattr(fs.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("denied")))
        with pytest.raises(OSError):
            fs.write_atomic(target, b"{}")
    assert not target.exists()
    assert not list(tmp_path.glob(".journal.json.*"))


@posix_only
def test_restore_rejects_archive_parent_symlink(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "backup.zip"
    backup(project, archive)
    real_parent = tmp_path / "real"
    real_parent.mkdir()
    shutil.copy2(archive, real_parent / "backup.zip")
    alias = tmp_path / "alias"
    alias.symlink_to(real_parent, target_is_directory=True)
    import agent_vault.validation as validation_module

    monkeypatch.setattr(validation_module, "trusted_link", lambda path: False)
    with pytest.raises(ValidationError, match="archive parent"):
        restore(tmp_path / "restore-target", alias / "backup.zip")


def test_rotation_recovery_rejects_unsafe_and_committed_journals(project: Path) -> None:
    """Links inside a 1.0.0 rotation leftover are never followed or trusted."""
    add_memory(project, make_memory("safe"))
    before = database_path(project).read_bytes()
    unsafe = project / ".agentvault" / ".rotation-unsafe"
    unsafe.mkdir(mode=0o700)
    (unsafe / "journal.json").write_text(json.dumps({"state": "committed"}), encoding="utf-8")
    if not IS_WINDOWS:
        (unsafe / "old.db").symlink_to(database_path(project))
    ensure_initialized(project)
    assert not unsafe.exists()
    assert database_path(project).read_bytes() == before
    assert [memory.id for memory in fetch_state(project).memories] == ["safe"]


def test_lifecycle_integrity_detects_row_mismatch_and_bad_ciphertext(project: Path) -> None:
    add_memory(project, make_memory("mismatch"))
    sql(project, "UPDATE memories SET created_at = '2020-01-01T00:00:00Z' WHERE id = 'mismatch'")
    with pytest.raises(LifecycleError, match="timestamp"):
        verify(project)
    sql(
        project,
        "UPDATE memories SET created_at = '2026-01-01T00:00:00Z', payload = ? "
        "WHERE id = 'mismatch'",
        (b"broken",),
    )
    with pytest.raises(LifecycleError, match="failed integrity"):
        verify(project)


def test_lifecycle_snapshot_and_checkpoint_failures(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FailingTarget:
        def close(self) -> None:
            return None

    with monkeypatch.context() as context:
        context.setattr(archive_module.sqlite3, "connect", lambda *a, **k: FailingTarget())
        with pytest.raises((AttributeError, TypeError, RepositoryError, sqlite3.Error)):
            archive_module.snapshot_database(database_path(project), tmp_path / "snapshot.db")

    class StubbornConnection:
        def execute(self, query: str) -> object:
            class Result:
                def fetchone(self) -> tuple[str]:
                    return ("wal",)

            return Result()

    with pytest.raises(RepositoryError, match="journal mode"):
        db.set_rollback_journal(StubbornConnection())  # type: ignore[arg-type]


def test_restore_rolls_back_existing_repository_on_post_install_failure(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_name = fetch_state(project).project["name"]
    other = tmp_path / "other"
    other.mkdir()
    initialize(other, "Other")
    archive = tmp_path / "rollback.zip"
    backup(other, archive)
    monkeypatch.setattr(
        lifecycle_module,
        "_release_sidecars",
        lambda paths: (_ for _ in ()).throw(LifecycleError("simulated failure before the switch")),
    )
    with pytest.raises(LifecycleError, match="simulated"):
        restore(project, archive, overwrite=True)
    monkeypatch.undo()
    assert fetch_state(project).project["name"] == original_name
    assert verify(project)["status"] == "ok"


def test_restore_rejects_unsafe_archive_member_mode(tmp_path: Path) -> None:
    archive = tmp_path / "unsafe-mode.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        info = zipfile.ZipInfo("manifest.json")
        info.external_attr = stat.S_IFLNK << 16
        bundle.writestr(info, b"{}")
    with pytest.raises(LifecycleError, match="unexpected|unsafe|missing"):
        restore(tmp_path / "unsafe-target", archive)


def test_lifecycle_directory_sidecar_and_integrity_failures(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_dir = tmp_path / "bad-dir"
    with monkeypatch.context() as context:
        denied = lambda *a, **k: (_ for _ in ()).throw(OSError(13, "denied"))  # noqa: E731
        context.setattr(fs.os, "mkdir", denied)  # POSIX creation
        context.setattr(fs._winsec, "create_private_directory", denied)  # Windows creation
        with pytest.raises(RepositoryError, match="directory"):
            fs.make_private_dir(bad_dir)
    key_path(project).unlink()
    with pytest.raises(RepositoryError, match="incomplete"):
        verify(project)


def test_lifecycle_integrity_and_repository_validation_branches(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_memory(project, make_memory("validation"))
    from agent_vault.crypto import load_key

    master = load_key(key_path(project))
    with monkeypatch.context() as context:
        context.setattr(db, "integrity_problems", lambda connection: ["bad"])
        with pytest.raises(LifecycleError, match="integrity"):
            archive_module.summarize_database(database_path(project), master)
    copied = tmp_path / "copy.db"
    shutil.copy2(database_path(project), copied)
    with sqlite3.connect(copied) as connection:
        connection.execute("UPDATE memories SET created_at = '2020-01-01T00:00:00Z'")
    connection.close()
    with pytest.raises(LifecycleError, match="timestamp"):
        archive_module.summarize_database(copied, master)
    # A schema 1.0 database is no longer refused: restore migrates it.
    legacy = copy_fixture("schema-1.0", tmp_path / "legacy")
    summary = archive_module.summarize_database(
        legacy / ".agentvault" / "context.db", load_key(legacy / ".agentvault" / "context.key")
    )
    assert summary.schema_version == "1.0" and summary.memory_count == 3
    archive = tmp_path / "mismatch.zip"
    backup(project, archive)
    rewritten = tmp_path / "rewritten.zip"
    _rewrite(archive, rewritten, lambda manifest: manifest.update(project_id="wrong"))
    with pytest.raises(LifecycleError, match="manifest"):
        restore(tmp_path / "mismatch-target", rewritten)


def test_archive_manifest_validation_errors(tmp_path: Path, project: Path) -> None:
    source = tmp_path / "source.zip"
    backup(project, source)
    cases = (
        ({"format": "wrong"}, "Unsupported"),
        ({"memory_count": -1}, "memory count"),
        ({"memory_count": True}, "memory count"),
        ({"created_at": "invalid"}, "timestamp"),
        ({"database_sha256": "not-a-digest"}, "integrity metadata"),
        ({"key_id": "zz"}, "integrity metadata"),
        ({"schema_version": "x"}, "schema version"),
    )
    for index, (changes, message) in enumerate(cases):
        target = tmp_path / f"invalid-{index}.zip"
        _rewrite(source, target, lambda manifest, c=changes: manifest.update(c))
        with pytest.raises(LifecycleError, match=message):
            restore(tmp_path / f"target-{index}", target)


def test_restore_missing_archive_and_memory_count_mismatch(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(LifecycleError, match="does not exist"):
        restore(tmp_path / "missing-target", tmp_path / "missing.zip")
    archive = tmp_path / "count.zip"
    backup(project, archive)
    # The count is checked on the staged copy, before anything is installed.
    # (It used to be re-checked after the switch, which turned a write by
    # another agent right after a restore into a false failure.)
    monkeypatch.setattr(lifecycle_module, "check_contents", lambda session: (99, []))
    with pytest.raises(LifecycleError, match="memory count"):
        restore(tmp_path / "count-target", archive)
    assert not (tmp_path / "count-target" / ".agentvault").exists()


def test_key_rotation_failure_before_and_after_journal(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_memory(project, make_memory("one"))
    add_memory(project, make_memory("two"))
    before = key_path(project).read_bytes()
    with monkeypatch.context() as context:
        context.setattr(
            fs, "write_atomic", lambda *a: (_ for _ in ()).throw(OSError("cannot stage"))
        )
        with pytest.raises(OSError):
            rotate_key(project)
    assert key_path(project).read_bytes() == before
    calls = {"n": 0}
    real_encode = lifecycle_module.encode_payload

    def fail_second(keys: object, memory: object) -> bytes:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated failure inside the re-encryption transaction")
        return real_encode(keys, memory)  # type: ignore[arg-type]

    with monkeypatch.context() as context:
        context.setattr(lifecycle_module, "encode_payload", fail_second)
        with pytest.raises(OSError):
            rotate_key(project)
    assert key_path(project).read_bytes() == before
    assert not (project / ".agentvault" / "context.key.pending").exists()
    assert sorted(memory.id for memory in fetch_state(project).memories) == ["one", "two"]
    assert verify(project)["status"] == "ok"


def test_integrity_and_repository_database_error_boundaries(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as context:
        context.setattr(db, "integrity_problems", lambda connection: ["not ok"])
        with pytest.raises(LifecycleError, match="integrity check failed"):
            verify(project)
    from agent_vault.crypto import load_key

    database_path(project).write_bytes(b"x" * 8192)
    with pytest.raises(RepositoryError):
        archive_module.summarize_database(database_path(project), load_key(key_path(project)))


def test_backup_and_restore_path_boundaries(tmp_path: Path, project: Path) -> None:
    valid = tmp_path / "valid.zip"
    backup(project, valid)
    if IS_WINDOWS:
        return
    destination = tmp_path / "destination"
    destination.mkdir()
    (destination / ".agentvault").symlink_to(project / ".agentvault", target_is_directory=True)
    with pytest.raises(LifecycleError, match="must not be a symlink"):
        restore(destination, valid, overwrite=True)


def test_archive_unsafe_member_and_manifest_field_validation(tmp_path: Path, project: Path) -> None:
    source = tmp_path / "source.zip"
    backup(project, source)
    with zipfile.ZipFile(source) as bundle:
        payloads = {name: bundle.read(name) for name in bundle.namelist()}
    unsafe = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(unsafe, "w") as bundle:
        for name, payload in payloads.items():
            info = zipfile.ZipInfo(name)
            if name == "context.db":
                info.external_attr = stat.S_IFLNK << 16
            bundle.writestr(info, payload)
    with pytest.raises(LifecycleError, match="unsafe member"):
        restore(tmp_path / "unsafe-target", unsafe)
    invalid_field = tmp_path / "missing-field.zip"
    manifest = json.loads(payloads["manifest.json"])
    del manifest["database_sha256"]
    with zipfile.ZipFile(invalid_field, "w") as bundle:
        bundle.writestr("manifest.json", json.dumps(manifest))
        bundle.writestr("context.db", payloads["context.db"])
        bundle.writestr("context.key", payloads["context.key"])
    with pytest.raises(LifecycleError, match="required integrity"):
        restore(tmp_path / "missing-field-target", invalid_field)


def test_rotation_recovery_manual_intervention_error(tmp_path: Path) -> None:
    """When verified copies disagree, recovery stops and keeps every file."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    storage = root / ".agentvault"
    journal = storage / ".rotation-ambiguous"
    journal.mkdir(mode=0o700)
    shutil.copy2(storage / "context.db", journal / "old.db")
    shutil.copy2(storage / "context.key", journal / "old.key")
    # The copies diverge: each holds a memory the other lacks.
    sql(root, "DELETE FROM memory_tags WHERE memory_id = 'fixture-0005'")
    sql(root, "DELETE FROM memories WHERE id = 'fixture-0005'")
    with sqlite3.connect(journal / "old.db") as connection:
        connection.execute("DELETE FROM memory_tags WHERE memory_id = 'fixture-0001'")
        connection.execute("DELETE FROM memories WHERE id = 'fixture-0001'")
    connection.close()
    restrict_tree(journal)
    before = {path.name for path in journal.iterdir()}
    live_before = (storage / "context.db").read_bytes()
    with pytest.raises(RecoveryRequiredError, match="disagree"):
        ensure_initialized(root)
    assert {path.name for path in journal.iterdir()} == before
    assert (storage / "context.db").read_bytes() == live_before


def test_rotation_leftover_with_more_memories_wins(tmp_path: Path) -> None:
    """A verified leftover copy that is a superset of the live vault is installed."""
    root = copy_fixture("schema-1.1", tmp_path / "project")
    storage = root / ".agentvault"
    journal = storage / ".rotation-superset"
    journal.mkdir(mode=0o700)
    shutil.copy2(storage / "context.db", journal / "old.db")
    shutil.copy2(storage / "context.key", journal / "old.key")
    restrict_tree(journal)
    sql(root, "DELETE FROM memory_tags WHERE memory_id = 'fixture-0005'")
    sql(root, "DELETE FROM memories WHERE id = 'fixture-0005'")
    ensure_initialized(root)
    ids = {memory.id for memory in fetch_state(root).memories}
    assert "fixture-0005" in ids and len(ids) == 5
    assert not journal.exists()


def test_final_crypto_path_and_lock_failure_branches(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import agent_vault.locking as locking_module
    from agent_vault.storage import repository_lock

    with monkeypatch.context() as context:
        context.setattr(
            locking_module.os, "open", lambda *a, **k: (_ for _ in ()).throw(OSError(13, "locked"))
        )
        with pytest.raises(RepositoryError, match="acquire"):
            with repository_lock(project):
                pass
    calls = {"n": 0}
    real_unlock = locking_module._unlock

    def fail_release(fd: int) -> None:
        calls["n"] += 1
        real_unlock(fd)
        raise OSError(5, "unlock denied")

    with monkeypatch.context() as context:
        context.setattr(locking_module, "_unlock", fail_release)
        with pytest.raises(RepositoryError, match="release"):
            with repository_lock(project):
                pass
    with repository_lock(project):
        pass


def test_status_reports_without_decrypting(project: Path) -> None:
    add_memory(project, make_memory())
    report = status(project)
    assert report["initialized"] is True
    assert report["schema_version"] == "2.0"
    assert report["migration_needed"] is False
    assert report["key_switch_pending"] is False
    assert report["interrupted_restore"] == []
    assert report["git_ignored"] is True


def test_errors_share_one_base_class() -> None:
    for error in (LifecycleError, RepositoryError, ValidationError, RecoveryRequiredError):
        assert issubclass(error, AgentVaultError)


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX permission bits")
def test_only_repair_tightens_a_key_that_was_readable_by_others(project: Path) -> None:
    """A widened key is reported, never silently fixed by an ordinary write."""
    key_path(project).chmod(0o644)
    with pytest.raises(Exception, match="too broad"):
        add_memory(project, make_memory())
    assert stat.S_IMODE(key_path(project).stat().st_mode) == 0o644
    report = verify(project, repair=True)
    assert any("rotate-key" in action for action in report["repaired"])
    assert stat.S_IMODE(key_path(project).stat().st_mode) == 0o600
    add_memory(project, make_memory())
