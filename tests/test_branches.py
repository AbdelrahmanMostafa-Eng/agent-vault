"""Error paths: each test drives one failure and checks the typed, safe outcome."""

from __future__ import annotations

import errno
import io
import json
import os
import shutil
import sqlite3
import sys
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

import diarist.archive as archive_module
import diarist.cli as cli_module
import diarist.legacy as legacy_module
import diarist.lifecycle as lifecycle_module
import diarist.locking as locking_module
import diarist.vault as vault_module
from diarist import _winsec, db, fs, gitguard, schema
from diarist.crypto import EncryptionError, create_key, encrypt_payload, load_key
from diarist.errors import (
    LifecycleError,
    RecoveryRequiredError,
    RepositoryError,
    ValidationError,
    VaultBusyError,
    describe_os_error,
)
from diarist.lifecycle import backup, restore, rotate_key, status, verify
from diarist.locking import VaultLock, lock_timeout
from diarist.storage import add_memory, fetch_state, initialize, list_memories, repository_dir
from diarist.validation import (
    normalize_root,
    reject_symlink,
    validate_archive_path,
    validate_tags,
)
from diarist.vault import VaultPaths, open_vault, resolve_key, validate_project_row
from tests.conftest import insert_raw_memory, make_memory, sql, vault_keys
from tests.helpers import IS_WINDOWS, copy_fixture, copy_vault_tree, run_cli

posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX-specific behavior")


def _raise(exc: BaseException):  # type: ignore[no-untyped-def]
    def raiser(*args: object, **kwargs: object) -> None:
        raise exc

    return raiser


# --- fs -------------------------------------------------------------------------------


def test_fs_link_and_permission_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with monkeypatch.context() as context:
        context.setattr(fs.os, "lstat", _raise(PermissionError(errno.EACCES, "denied")))
        with pytest.raises(ValidationError, match="unable to inspect"):
            fs.reject_link(tmp_path / "x", "thing")
    target = tmp_path / "file"
    target.write_bytes(b"x")
    with monkeypatch.context() as context:
        context.setattr(fs.os, "chmod", _raise(PermissionError(errno.EPERM, "denied")))
        context.setattr(fs._winsec, "protect_file", _raise(PermissionError(errno.EPERM, "denied")))
        context.setattr(
            fs._winsec, "protect_directory", _raise(PermissionError(errno.EPERM, "denied"))
        )
        with pytest.raises(RepositoryError, match="Unable to restrict Diarist file"):
            fs.harden_file(target)
        with pytest.raises(RepositoryError, match="Unable to restrict Diarist directory"):
            fs.harden_dir(tmp_path)
    with pytest.raises(RepositoryError, match="not a directory"):
        fs.harden_dir(target)


def test_fs_write_failures_leave_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "new"
    with monkeypatch.context() as context:
        context.setattr(fs.os, "write", _raise(OSError(errno.ENOSPC, "full")))
        with pytest.raises(OSError):
            fs.write_new_file(target, b"data")
    assert not target.exists()
    with monkeypatch.context() as context:
        context.setattr(fs.os, "replace", _raise(OSError(errno.EIO, "io")))
        real_unlink = Path.unlink
        context.setattr(Path, "unlink", _raise(OSError(errno.EIO, "io")))
        with pytest.raises(OSError):
            fs.write_atomic(target, b"data")
        context.setattr(Path, "unlink", real_unlink)
    for leftover in tmp_path.glob(".new.*"):
        leftover.unlink()


def test_fs_private_reads_are_bounded_and_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "secret"
    fs.write_new_file(path, b"x" * 100)
    with pytest.raises(ValidationError, match="larger than expected"):
        fs.read_private_file(path, "secret", max_bytes=10)
    real_fstat = os.fstat

    class Small:
        def __init__(self, info: os.stat_result) -> None:
            self.st_mode = info.st_mode
            self.st_size = 1

    with monkeypatch.context() as context:
        context.setattr(fs.os, "fstat", lambda fd: Small(real_fstat(fd)))
        with pytest.raises(ValidationError, match="larger than expected"):
            fs.read_private_file(path, "secret", max_bytes=10)
    with monkeypatch.context() as context:
        context.setattr(fs.os, "open", _raise(PermissionError(errno.EACCES, "denied")))
        with pytest.raises(RepositoryError, match="Unable to open secret"):
            fs.read_private_file(path, "secret", max_bytes=1000)


def test_fs_gitignore_tree_and_samefile_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert fs.ensure_self_ignoring(tmp_path) is True
    assert fs.ensure_self_ignoring(tmp_path) is False
    (tmp_path / ".gitignore").write_text("other\n")
    assert fs.ensure_self_ignoring(tmp_path) is True
    with monkeypatch.context() as context:
        context.setattr(Path, "read_bytes", _raise(PermissionError(errno.EACCES, "denied")))
        with pytest.raises(RepositoryError, match="vault .gitignore"):
            fs.ensure_self_ignoring(tmp_path)
    assert fs.same_file(tmp_path / "missing-a", tmp_path / "missing-b") is False
    if not IS_WINDOWS:
        target = tmp_path / "dir"
        target.mkdir()
        (target / "kept").write_text("x")
        link = tmp_path / "link"
        link.symlink_to(target, target_is_directory=True)
        fs.remove_tree(link)
        assert (target / "kept").exists() and not link.exists()


# --- locking -----------------------------------------------------------------------


def test_lock_timeout_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DIARIST_LOCK_TIMEOUT", "")
    assert lock_timeout() == locking_module.DEFAULT_TIMEOUT
    monkeypatch.setenv("DIARIST_LOCK_TIMEOUT", "2.5")
    assert lock_timeout() == 2.5
    for bad in ("abc", "-1", "nan", "1e9"):
        monkeypatch.setenv("DIARIST_LOCK_TIMEOUT", bad)
        with pytest.raises(RepositoryError, match="DIARIST_LOCK_TIMEOUT"):
            lock_timeout()


def test_lock_failure_paths(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    storage = repository_dir(project)
    lock = VaultLock(storage, exclusive=True, timeout=1)
    with lock:
        with pytest.raises(RepositoryError, match="already held"):
            lock.acquire()
    lock.release()
    with pytest.raises(RepositoryError, match="not initialized"):
        VaultLock(project / "missing", exclusive=True, timeout=1).acquire()
    with monkeypatch.context() as context:
        context.setattr(locking_module.os, "open", _raise(FileNotFoundError(errno.ENOENT, "gone")))
        with pytest.raises(RepositoryError, match="not initialized"):
            VaultLock(storage, exclusive=True, timeout=1).acquire()
    with monkeypatch.context() as context:
        context.setattr(locking_module, "_try_lock", _raise(OSError(errno.ENOLCK, "no locks")))
        with pytest.raises(RepositoryError, match="acquire"):
            VaultLock(storage, exclusive=False, timeout=1).acquire()
    with monkeypatch.context() as context:
        context.setattr(locking_module.os, "fstat", _raise(OSError(errno.EBADF, "bad")))
        context.setattr(locking_module, "_try_lock", lambda fd, exclusive: True)
        attempts = {"n": 0}
        real_open = locking_module.os.open

        def counted(*args: object, **kwargs: object) -> int:
            attempts["n"] += 1
            if attempts["n"] > 3:
                raise FileNotFoundError(errno.ENOENT, "stop")
            return real_open(*args, **kwargs)  # type: ignore[arg-type]

        context.setattr(locking_module.os, "open", counted)
        context.setattr(locking_module, "_unlock", lambda fd: None)
        with pytest.raises(RepositoryError):
            VaultLock(storage, exclusive=True, timeout=1).acquire()
        assert attempts["n"] > 3


def test_busy_vault_reports_clearly(project: Path) -> None:
    storage = repository_dir(project)
    with VaultLock(storage, exclusive=True, timeout=1):
        with pytest.raises(VaultBusyError, match="busy"):
            VaultLock(storage, exclusive=False, timeout=0.05).acquire()


# --- cli --------------------------------------------------------------------------


def test_cli_input_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    initialize(tmp_path)
    assert cli_module.main(["fetch", str(tmp_path), "--limit", "abc"]) == 2
    assert "integer" in capsys.readouterr().err
    with pytest.raises(ValidationError, match="exceeds"):
        cli_module._decode_input(b"x" * (4 * 1_048_576 + 1), "stdin content")
    directory = tmp_path / "a-directory"
    directory.mkdir()
    if not IS_WINDOWS:
        assert cli_module.main(["record", "--file", str(directory), "--path", str(tmp_path)]) == 1
        assert "regular file" in capsys.readouterr().err
    sparse = tmp_path / "sparse.txt"
    with sparse.open("wb") as handle:
        handle.truncate(5 * 1024 * 1024)
    assert cli_module.main(["record", "--file", str(sparse), "--path", str(tmp_path)]) == 1
    assert "exceeds" in capsys.readouterr().err
    with monkeypatch.context() as context:
        context.setattr(cli_module.os, "open", _raise(PermissionError(errno.EACCES, "denied")))
        assert cli_module.main(["record", "--file", str(sparse), "--path", str(tmp_path)]) == 1
        assert "could not be read" in capsys.readouterr().err
    monkeypatch.setattr(sys, "stdin", io.StringIO("text stdin without a byte buffer"))
    assert cli_module.main(["record", "--stdin", "--path", str(tmp_path)]) == 0
    capsys.readouterr()


@pytest.mark.parametrize(
    "error,expected",
    [
        (OSError(errno.ENOSPC, "full"), "operation failed: no space left on the device"),
        (sqlite3.OperationalError("disk I/O error"), "database is unavailable or corrupted"),
        (BrokenPipeError(errno.EPIPE, "pipe"), ""),
    ],
)
def test_cli_maps_unexpected_lower_level_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    expected: str,
) -> None:
    monkeypatch.setattr(cli_module, "status", _raise(error))
    monkeypatch.setattr(cli_module, "_silence_stdout", lambda: None)
    assert cli_module.main(["status", str(tmp_path)]) == 1
    assert expected in capsys.readouterr().err


def test_cli_debug_mode_prints_the_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("DIARIST_DEBUG", "1")
    monkeypatch.setattr(cli_module, "status", _raise(ZeroDivisionError("boom")))
    assert cli_module.main(["status", str(tmp_path)]) == 1
    assert "Traceback" in capsys.readouterr().err
    monkeypatch.delenv("DIARIST_DEBUG")
    monkeypatch.setenv("AGENT_VAULT_DEBUG", "1")
    assert cli_module.main(["status", str(tmp_path)]) == 1
    assert "Traceback" in capsys.readouterr().err
    monkeypatch.setenv("DIARIST_DEBUG", "")
    assert cli_module.main(["status", str(tmp_path)]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_silence_stdout_tolerates_missing_descriptor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    cli_module._silence_stdout()


def test_os_error_descriptions_are_path_free() -> None:
    assert (
        describe_os_error(OSError(errno.EROFS, "x", "/secret/path"))
        == "the file system is read-only"
    )
    assert "operating-system error" in describe_os_error(OSError(12345, "odd"))


# --- vault ------------------------------------------------------------------------


def test_session_edges(tmp_path: Path, project: Path) -> None:
    assert vault_module.legacy_rotation_dirs(VaultPaths(tmp_path / "nowhere")) == []
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    with open_vault(legacy, write=False) as session:
        with pytest.raises(RepositoryError, match="migrated"):
            _ = session.current_keys
    insert_raw_memory(project, "text-payload", b"x")
    sql(project, "UPDATE memories SET payload = 'not a blob' WHERE id = 'text-payload'")
    with pytest.raises(RepositoryError, match="corrupted"):
        fetch_state(project)


def test_project_row_shapes() -> None:
    with pytest.raises(RepositoryError, match="missing required fields"):
        validate_project_row({"name": "x"})
    with pytest.raises(RepositoryError, match="invalid"):
        validate_project_row(
            {"project_id": "p", "name": "x", "root_path": 7, "created_at": "2026-01-01T00:00:00Z"}
        )


def test_key_fingerprint_problems(tmp_path: Path, project: Path) -> None:
    sql(project, "UPDATE metadata SET value = 'zz' WHERE key = 'key_id'")
    with pytest.raises(RepositoryError, match="key fingerprint"):
        fetch_state(project)
    sql(project, f"UPDATE metadata SET value = '{vault_keys(project).key_id}' WHERE key = 'key_id'")
    other = tmp_path / "other.key"
    create_key(other)
    paths = VaultPaths(project)
    paths.key.unlink()
    shutil.copyfile(other, paths.key)
    fs.harden_file(paths.key)
    with pytest.raises(RepositoryError, match="does not belong"):
        fetch_state(project)
    paths.key.unlink()
    with pytest.raises(RepositoryError, match="incomplete"):
        resolve_key(paths, "0" * 32)


def test_writers_remove_orphaned_temporaries(project: Path) -> None:
    storage = repository_dir(project)
    orphan = storage / ".context.db.0123456789abcdef.tmp"
    orphan.write_bytes(b"left by a crash")
    staging = storage / ".staging-abc"
    staging.mkdir()
    add_memory(project, make_memory())
    assert not orphan.exists() and not staging.exists()


def test_reads_continue_when_gitignore_cannot_be_written(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repository_dir(project) / ".gitignore").unlink()
    monkeypatch.setattr(fs, "ensure_self_ignoring", _raise(OSError(errno.EROFS, "read-only")))
    assert fetch_state(project).memories == ()


def test_reader_retries_when_1_0_0_leftovers_appear_mid_open(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = {"n": 0}
    real = vault_module.legacy_rotation_dirs

    def appearing(paths: VaultPaths) -> list[Path]:
        calls["n"] += 1
        return [Path("x")] if calls["n"] == 2 else real(paths)

    monkeypatch.setattr(vault_module, "legacy_rotation_dirs", appearing)
    with pytest.raises(VaultBusyError, match="changed"):
        fetch_state(project)


def test_legacy_timestamp_mismatch_and_failed_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy = copy_fixture("schema-1.1", tmp_path / "legacy")
    sql(legacy, "UPDATE memories SET created_at = '2020-01-01T00:00:00Z' WHERE id = 'fixture-0001'")
    with pytest.raises(RepositoryError, match="timestamp"):
        fetch_state(legacy)
    healthy = copy_fixture("schema-1.1", tmp_path / "healthy")
    monkeypatch.setattr(vault_module, "migrate_database", _raise(RepositoryError("simulated")))
    with pytest.raises(RepositoryError, match="Schema migration failed"):
        add_memory(healthy, make_memory())


def test_initialize_races_and_cleanup_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "race"
    root.mkdir()

    def lose_race(source: object, destination: Path) -> None:
        Path(destination).mkdir()
        (Path(destination) / "someone-else").write_text("x")
        raise OSError(errno.ENOTEMPTY, "not empty")

    with monkeypatch.context() as context:
        context.setattr(vault_module.os, "rename", lose_race)
        with pytest.raises(RepositoryError, match="already initialized"):
            initialize(root)
    other = tmp_path / "other"
    other.mkdir()
    with monkeypatch.context() as context:
        context.setattr(vault_module, "create_database", _raise(OSError(errno.EIO, "io")))
        context.setattr(fs, "remove_tree", _raise(OSError(errno.EBUSY, "busy")))
        with pytest.raises(RepositoryError, match="initialize"):
            initialize(other)
    for leftover in other.glob(".diarist.tmp-*"):
        shutil.rmtree(leftover)
    with monkeypatch.context() as context:
        context.setattr(vault_module.os, "rename", _raise(OSError(errno.EXDEV, "cross-device")))
        with pytest.raises(RepositoryError, match="initialize"):
            initialize(other)


# --- schema and db -----------------------------------------------------------------


def _db(path: Path, *statements: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    for statement in statements:
        connection.execute(statement)
    return connection


def test_schema_shape_refuses_foreign_layouts(tmp_path: Path, project: Path) -> None:
    with closing(sqlite3.connect(repository_dir(project) / "context.db")) as connection:
        connection.execute("CREATE TRIGGER sneaky AFTER INSERT ON memories BEGIN SELECT 1; END")
        with pytest.raises(RepositoryError, match="triggers or views"):
            schema.check_shape(connection, schema.CURRENT_VERSION)
        connection.execute("DROP TRIGGER sneaky")
        connection.execute("CREATE TABLE extra (x)")
        with pytest.raises(RepositoryError, match="schema 2.0"):
            schema.check_shape(connection, schema.CURRENT_VERSION)
        connection.execute("DROP TABLE extra")
        connection.execute("ALTER TABLE project ADD COLUMN extra TEXT")
        with pytest.raises(RepositoryError, match="schema 2.0"):
            schema.check_shape(connection, schema.CURRENT_VERSION)
    with closing(
        _db(
            tmp_path / "legacy.db",
            "CREATE TABLE memories (id, created_at, payload)",
            "CREATE TABLE odd (x)",
        )
    ) as connection:
        with pytest.raises(RepositoryError, match="1.x layout"):
            schema.check_shape(connection, (1, 0))
    with closing(
        _db(
            tmp_path / "legacy2.db",
            "CREATE TABLE memories (id, payload)",
            "CREATE TABLE project (id, project_id, name, root_path, created_at)",
        )
    ) as connection:
        with pytest.raises(RepositoryError, match="1.x layout"):
            schema.check_shape(connection, (1, 0))


def test_sqlite_errors_translate_to_safe_messages(tmp_path: Path) -> None:
    assert "No space left" in str(
        db.translate(sqlite3.OperationalError("database or disk is full"))
    )
    assert "read-only" in str(
        db.translate(sqlite3.OperationalError("attempt to write a readonly database"))
    )
    assert isinstance(db.translate(sqlite3.OperationalError("database is locked")), VaultBusyError)
    assert "inconsistent change" in str(
        db.translate(sqlite3.IntegrityError("UNIQUE constraint failed"))
    )
    with pytest.raises(RepositoryError, match="incomplete"):
        with db.connect(tmp_path / "missing.db"):
            pass


# --- crypto and validation ---------------------------------------------------------


def vault_keys_for(key_file: Path):  # type: ignore[no-untyped-def]
    from diarist.crypto import derive_keys

    return derive_keys(load_key(key_file)).payload


def test_crypto_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    nested = tmp_path / "a" / "b" / "context.key"
    create_key(nested)
    assert load_key(nested)
    with monkeypatch.context() as context:
        context.setattr(
            fs, "read_private_file", _raise(RepositoryError("Unable to open encryption key: x"))
        )
        with pytest.raises(EncryptionError, match="Unable to inspect"):
            load_key(nested)
    with pytest.raises(EncryptionError, match="encrypt"):
        encrypt_payload(vault_keys_for(nested), "lone \udcff surrogate")


def test_validation_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from diarist.validation import validate_memory_dict

    with pytest.raises(ValidationError, match="tags must be a list"):
        validate_memory_dict(
            {
                "id": "a",
                "kind": "note",
                "content": "x",
                "tags": "nope",
                "created_at": "2026-01-01T00:00:00Z",
            }
        )
    with pytest.raises(ValidationError, match="must be text"):
        validate_tags([7])  # type: ignore[list-item]
    import diarist.validation as validation_module

    with monkeypatch.context() as context:
        context.setattr(validation_module, "is_link", _raise(OSError(errno.EACCES, "denied")))
        with pytest.raises(ValidationError, match="unable to inspect"):
            normalize_root(tmp_path)
        with pytest.raises(ValidationError, match="inspect"):
            reject_symlink(tmp_path / "x", "thing")
    if not IS_WINDOWS:
        link = tmp_path / "archive.zip"
        link.symlink_to(tmp_path / "elsewhere.zip")
        with pytest.raises(ValidationError, match="symlink"):
            validate_archive_path(link)
        with monkeypatch.context() as context:
            context.setattr(
                validation_module.os, "lstat", _raise(PermissionError(errno.EACCES, "denied"))
            )
            assert validation_module.trusted_link(tmp_path) is False
    with monkeypatch.context() as context:
        real_lstat = os.lstat

        def failing_for_archive(path: object, *args: object, **kwargs: object) -> os.stat_result:
            if str(path).endswith("target.zip"):
                raise PermissionError(errno.EACCES, "denied")
            return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        context.setattr(validation_module.os, "lstat", failing_for_archive)
        context.setattr(validation_module, "is_link", lambda path: False)
        with pytest.raises(ValidationError, match="unable to inspect archive path"):
            validate_archive_path(tmp_path / "target.zip")


def test_windows_dacl_rules_are_strict() -> None:
    assert _winsec.dacl_problem("D:P(A;;FA;;;OW)") is None
    assert _winsec.dacl_problem("D:AI(A;ID;FA;;;OW)") is None
    assert _winsec.dacl_problem("D:P(D;;FA;;;WD)(A;;FA;;;OW)") is None
    assert "everyone" in str(_winsec.dacl_problem("D:NO_ACCESS_CONTROL"))
    assert "everyone" in str(_winsec.dacl_problem(""))
    assert "other accounts" in str(_winsec.dacl_problem("D:P(A;;FA;;;OW)(A;;FR;;;BU)"))
    assert "cannot be interpreted" in str(_winsec.dacl_problem("D:P(A;;FA)"))
    if not IS_WINDOWS:
        for function in (
            _winsec.protect_file,
            _winsec.protect_directory,
            _winsec.read_dacl,
            _winsec.create_private_file,
            _winsec.create_private_directory,
        ):
            with pytest.raises(NotImplementedError):
                function(Path("x"))


def test_gitguard_without_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gitguard, "git_executable", lambda: None)
    assert gitguard.tracked_vault_files(tmp_path) is None
    assert gitguard.exposed_to_git(tmp_path / "x.zip") is False
    monkeypatch.setattr(gitguard, "git_executable", lambda: "/bin/true")
    monkeypatch.setattr(gitguard.subprocess, "run", _raise(OSError(errno.ENOENT, "gone")))
    assert gitguard.tracked_vault_files(tmp_path) is None


def test_add_memory_reports_validation_errors_as_repository_errors(project: Path) -> None:
    with pytest.raises(RepositoryError, match="content"):
        add_memory(project, make_memory(content="\x00"))
    with pytest.raises(RepositoryError, match="tag"):
        list_memories(project, tag="")


# --- lifecycle ----------------------------------------------------------------------


def test_verify_on_legacy_layouts_and_bad_sort_keys(tmp_path: Path, project: Path) -> None:
    legacy = copy_fixture("schema-1.0", tmp_path / "legacy")
    report = verify(legacy)
    assert report["status"] == "ok" and report["schema_version"] == "1.0"
    assert any("1.0.0 format" in warning for warning in report["warnings"])
    add_memory(project, make_memory())
    sql(project, "UPDATE memories SET sort_key = 'wrong'")
    with pytest.raises(LifecycleError, match="search index"):
        verify(project)
    assert run_cli("verify", "--repair", str(project)).returncode == 0
    assert verify(project)["status"] == "ok"


def test_verify_warns_about_legacy_text_and_hard_links(tmp_path: Path, project: Path) -> None:
    insert_raw_memory(
        project,
        "legacy-text",
        {
            "id": "legacy-text",
            "kind": "note",
            "content": "c1 \u009b",
            "tags": [],
            "source": None,
            "sensitivity": "normal",
            "created_at": "2026-01-01T00:00:00Z",
        },
    )
    assert run_cli("verify", "--repair", str(project)).returncode == 0
    os.link(repository_dir(project) / "context.key", tmp_path / "linked.key")
    warnings = verify(project)["warnings"]
    assert any("older version" in warning for warning in warnings)
    assert any("hard links" in warning for warning in warnings)


def test_repair_removes_stray_tag_rows(project: Path) -> None:
    add_memory(project, make_memory())
    sql(project, "INSERT INTO memory_tags (memory_id, tag_token) VALUES ('ghost', 'x')")
    with pytest.raises((LifecycleError, RepositoryError)):
        verify(project)
    repaired = run_cli("verify", "--repair", str(project))
    assert repaired.returncode == 0, repaired.stderr
    assert any("rebuilt" in action for action in json.loads(repaired.stdout)["repaired"])


def test_repair_without_a_vault(tmp_path: Path) -> None:
    with pytest.raises(RepositoryError, match="not initialized"):
        verify(tmp_path, repair=True)


def test_backup_destination_edges(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = VaultPaths(project)
    with monkeypatch.context() as context:
        context.setattr(fs, "same_file", lambda first, second: second == paths.storage)
        with pytest.raises(LifecycleError, match="inside a Diarist directory"):
            lifecycle_module.check_backup_destination(tmp_path / "x.zip", paths)
    existing = tmp_path / "existing.zip"
    existing.write_bytes(b"x")
    with monkeypatch.context() as context:
        context.setattr(fs, "same_file", lambda first, second: second == paths.key)
        with pytest.raises(LifecycleError, match="inside a Diarist directory"):
            lifecycle_module.check_backup_destination(existing, paths)
    with monkeypatch.context() as context:
        context.setattr(Path, "mkdir", _raise(PermissionError(errno.EACCES, "denied")))
        with pytest.raises(LifecycleError, match="destination directory"):
            backup(project, tmp_path / "new-dir" / "x.zip")


def test_stale_backup_temporaries_are_removed(tmp_path: Path, project: Path) -> None:
    destination = tmp_path / "vault.zip"
    stale_file = tmp_path / ".vault.zip.0123456789abcdef.tmp"
    stale_dir = tmp_path / ".vault.zip.snapshot-0123456789abcdef0123456789abcdef"
    fresh_file = tmp_path / ".vault.zip.fedcba9876543210.tmp"
    stale_file.write_bytes(b"key inside")
    stale_dir.mkdir()
    fresh_file.write_bytes(b"in progress")
    old = 1_000_000_000
    os.utime(stale_file, (old, old))
    os.utime(stale_dir, (old, old))
    backup(project, destination)
    assert not stale_file.exists() and not stale_dir.exists() and fresh_file.exists()


def test_restore_edge_failures(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    with monkeypatch.context() as context:
        context.setattr(fs, "free_bytes", lambda path: 0)
        with pytest.raises(LifecycleError, match="free space"):
            restore(tmp_path / "no-space", archive)
    with monkeypatch.context() as context:
        context.setattr(lifecycle_module, "stream_member", _raise(OSError(errno.EIO, "io")))
        with pytest.raises(LifecycleError, match="could not be read"):
            restore(tmp_path / "io-error", archive)
    with monkeypatch.context() as context:
        context.setattr(lifecycle_module, "stream_member", lambda bundle, info, path: ("0" * 64, 0))
        with pytest.raises(LifecycleError, match="does not match"):
            restore(tmp_path / "digest", archive)
    with monkeypatch.context() as context:
        context.setattr(lifecycle_module, "summarize_database", _raise(RepositoryError("x")))
        with pytest.raises(LifecycleError, match="failed integrity verification"):
            restore(tmp_path / "summary", archive)
    # The staged copy's full check counts a different number of memories than
    # the manifest declares (the check that runs before anything is switched).
    with monkeypatch.context() as context:
        context.setattr(lifecycle_module, "check_contents", lambda session: (99, []))
        with pytest.raises(LifecycleError, match="memory count does not match"):
            restore(tmp_path / "drift", archive)
    assert not (tmp_path / "drift" / ".diarist").exists()
    with monkeypatch.context() as context:
        context.setattr(
            lifecycle_module, "check_contents", _raise(LifecycleError("index is damaged"))
        )
        with pytest.raises(LifecycleError, match="nothing was changed: index is damaged"):
            restore(tmp_path / "unverified", archive)
    assert not (tmp_path / "unverified" / ".diarist").exists()
    with monkeypatch.context() as context:
        context.setattr(Path, "mkdir", _raise(PermissionError(errno.EACCES, "denied")))
        with pytest.raises(LifecycleError, match="restore destination directory"):
            restore(tmp_path / "cannot-create", archive)


def test_restore_force_over_a_damaged_vault_keeps_a_raw_copy(tmp_path: Path, project: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    initialize(other, "Other")
    archive = tmp_path / "other.zip"
    backup(other, archive)
    add_memory(project, make_memory("damaged"))
    database = repository_dir(project) / "context.db"
    database.write_bytes(database.read_bytes()[:2048])
    result = restore(project, archive, overwrite=True)
    raw = Path(result["previous_vault_backup"])
    assert raw.is_dir() and (raw / "context.db").is_file() and (raw / "context.key").is_file()
    assert fetch_state(project).project["name"] == "Other"


def test_restore_force_over_a_legacy_vault_and_a_vault_with_sidecars(
    tmp_path: Path, project: Path
) -> None:
    legacy = copy_fixture("hot-wal", tmp_path / "legacy")
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    result = restore(legacy, archive, overwrite=True)
    assert Path(result["previous_vault_backup"]).is_file()
    assert not Path(f"{repository_dir(legacy) / 'context.db'}-wal").exists()
    assert verify(legacy)["status"] == "ok"


def test_restore_force_when_recovery_of_the_old_vault_fails(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    monkeypatch.setattr(lifecycle_module, "recover", _raise(RecoveryRequiredError("ambiguous")))
    assert restore(project, archive, overwrite=True)["status"] == "restored"


def test_rotation_cleanup_when_pending_key_cannot_be_removed(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_memory(project, make_memory())
    monkeypatch.setattr(lifecycle_module, "encode_payload", _raise(OSError(errno.EIO, "io")))
    real_unlink = Path.unlink

    def stubborn(self: Path, *args: object, **kwargs: object) -> None:
        if self.name == "context.key.pending":
            raise PermissionError(errno.EACCES, "denied")
        real_unlink(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "unlink", stubborn)
    with pytest.raises(OSError):
        rotate_key(project)
    monkeypatch.undo()
    assert fetch_state(project).memories
    assert run_cli("record", "next write finalizes", "--path", str(project)).returncode == 0
    assert not (repository_dir(project) / "context.key.pending").exists()


def test_status_without_key_or_database(tmp_path: Path) -> None:
    initialize(tmp_path)
    (repository_dir(tmp_path) / "context.key").unlink()
    report = status(tmp_path)
    assert report["initialized"] is False and report["database_exists"] is True


# --- archive and legacy ------------------------------------------------------------


def test_archive_reader_edges(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "vault.zip"
    backup(project, archive)
    with monkeypatch.context() as context:
        context.setattr(archive_module, "MAX_TOTAL_BYTES", 10)
        with pytest.raises(LifecycleError, match="too large"):
            restore(tmp_path / "total", archive)

    class Short(io.BytesIO):
        def __enter__(self) -> Short:
            return self

    with zipfile.ZipFile(archive) as bundle:
        info = bundle.getinfo("context.key")
        with monkeypatch.context() as context:
            context.setattr(bundle, "open", lambda member: Short(b"short"))
            with pytest.raises(LifecycleError, match="size is inconsistent"):
                archive_module.stream_member(bundle, info, None)
    with zipfile.ZipFile(archive) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
    for change, message in (
        ({"created_at": 5}, "timestamp"),
        ({"version": "1"}, "does not match its format"),
    ):
        broken = dict(manifest, **change)
        with pytest.raises(LifecycleError, match=message):
            archive_module.parse_manifest(json.dumps(broken).encode())
    with pytest.raises(LifecycleError, match="could not be read"):
        archive_module.verify_archive(tmp_path / "missing.zip")
    (tmp_path / "garbage.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    with pytest.raises(LifecycleError, match="invalid or damaged|unexpected"):
        archive_module.verify_archive(tmp_path / "garbage.zip")


def test_archive_writer_edges(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from diarist.crypto import load_key as load

    database = repository_dir(project) / "context.db"
    other = tmp_path / "other.key"
    create_key(other)
    with pytest.raises(LifecycleError, match="does not belong"):
        archive_module.summarize_database(database, load(other))
    with monkeypatch.context() as context:
        context.setattr(fs, "free_bytes", lambda path: 0)
        with pytest.raises(LifecycleError, match="free space"):
            backup(project, tmp_path / "full.zip")
    destination = tmp_path / "race.zip"
    snapshot = tmp_path / "snapshot.db"
    archive_module.snapshot_database(database, snapshot)
    master = load(repository_dir(project) / "context.key")
    manifest = archive_module.build_manifest(snapshot, master)
    verify = archive_module.verify_archive

    def another_backup_finishes_first(path: Path, expected: object = None) -> object:
        checked = verify(path, manifest)
        destination.write_bytes(b"the other backup")
        return checked

    with monkeypatch.context() as context:
        context.setattr(archive_module, "verify_archive", another_backup_finishes_first)
        with pytest.raises(LifecycleError, match="already exists"):
            archive_module.write_archive(destination, snapshot, master, manifest, overwrite=False)
    assert destination.read_bytes() == b"the other backup"
    assert not list(tmp_path.glob(".race.zip.*"))


def test_legacy_probe_and_restore_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    storage = repository_dir(root)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    with monkeypatch.context() as context:
        context.setattr(db, "integrity_problems", lambda connection: ["bad"])
        assert (
            legacy_module.probe_pair(storage / "context.db", storage / "context.key", scratch)
            is None
        )
    current = tmp_path / "current"
    current.mkdir()
    initialize(current)
    other_key = tmp_path / "other.key"
    create_key(other_key)
    assert (
        legacy_module.probe_pair(repository_dir(current) / "context.db", other_key, scratch) is None
    )
    probe = legacy_module.probe_pair(
        repository_dir(current) / "context.db", repository_dir(current) / "context.key", scratch
    )
    assert probe is not None and probe.memory_ids == frozenset()
    file_leftover = storage / ".rotation-file"
    file_leftover.write_text("not a directory")
    with pytest.raises(RecoveryRequiredError, match="not a directory"):
        fetch_state(root)
    file_leftover.unlink()
    junk = storage / ".rotation-junk"
    junk.mkdir()
    (storage / "context.db").write_bytes(b"garbage" * 100)
    with pytest.raises(RecoveryRequiredError, match="no complete database"):
        fetch_state(root)
    vault_paths = VaultPaths(root)
    legacy_module.recover_rotation(VaultPaths(tmp_path / "none"))
    assert legacy_module.recover_restore(root) == (None, [])
    assert vault_paths


def test_legacy_rotation_replaces_a_live_database_that_has_sidecars(tmp_path: Path) -> None:
    root = copy_fixture("rotation-crash-5", tmp_path / "project")
    storage = repository_dir(root)
    Path(f"{storage / 'context.db'}-journal").write_bytes(b"")
    (storage / "context.key").unlink()
    expected = {
        m["id"]
        for m in json.loads(
            (
                Path(__file__).parent / "fixtures" / "v1.0.0" / "rotation-crash-5" / "fixture.json"
            ).read_text()
        )["fetch_before_rotation"]["memories"]
    }
    assert {memory.id for memory in fetch_state(root).memories} == expected


def test_legacy_restore_repair_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = copy_fixture("restore-crash", tmp_path / "project")
    previous = next(root.glob(".agentvault.previous-*"))
    twin = root / ".agentvault.previous-twin"
    copy_vault_tree(previous, twin)
    with pytest.raises(RecoveryRequiredError, match="more than one verifies"):
        verify(root, repair=True)
    shutil.rmtree(twin)
    (previous / "context.db").write_bytes(b"garbage")
    staged = next(root.glob(".agentvault.restore-*"))
    (staged / "context.db").write_bytes(b"garbage")
    with pytest.raises(RecoveryRequiredError, match="no complete vault copy"):
        verify(root, repair=True)
    fresh = copy_fixture("restore-crash", tmp_path / "fresh")
    with monkeypatch.context() as context:
        context.setattr(legacy_module.os, "rename", _raise(OSError(errno.EXDEV, "x")))
        with pytest.raises(RepositoryError, match="back in place"):
            verify(fresh, repair=True)
    staged_only = copy_fixture("restore-crash", tmp_path / "staged-only")
    for path in staged_only.glob(".agentvault.previous-*"):
        shutil.rmtree(path)
    report = verify(staged_only, repair=True)
    assert report["status"] == "ok"


def test_snapshot_and_open_failures_surface_as_errors(project: Path, tmp_path: Path) -> None:
    with pytest.raises(RepositoryError):
        archive_module.snapshot_database(tmp_path / "missing.db", tmp_path / "out.db")


def test_unwritable_key_file_payload_bytes(project: Path) -> None:
    key = load_key(repository_dir(project) / "context.key")
    assert isinstance(key, bytes)
    assert encrypt_payload(vault_keys(project).payload, "x")


@posix_only
def test_normalize_root_resolves_user_symlinks(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "alias").symlink_to(real, target_is_directory=True)
    assert (
        normalize_root(tmp_path / "alias" / "child", must_exist=False) == real.resolve() / "child"
    )


def test_repair_removes_stale_temporary_directories(tmp_path: Path) -> None:
    initialize(tmp_path)
    stale = tmp_path / ".diarist.tmp-0123456789abcdef"
    fresh = tmp_path / ".diarist.tmp-fedcba9876543210"
    for directory in (stale, fresh):
        directory.mkdir()
        (directory / "context.key").write_bytes(b"left by a killed init")
    old = 1_000_000_000
    os.utime(stale, (old, old))
    report = verify(tmp_path, repair=True)
    assert not stale.exists() and fresh.exists()
    assert any(stale.name in action for action in report["repaired"])
    assert status(tmp_path)["incomplete_initializations"] == [fresh.name]


def test_git_lookup_skips_relative_and_missing_path_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable_dir = tmp_path / "bin"
    executable_dir.mkdir()
    name = "git.exe" if sys.platform == "win32" else "git"
    program = executable_dir / name
    program.write_bytes(b"")
    program.chmod(0o755)
    monkeypatch.setenv(
        "PATH",
        os.pathsep.join(["", ".", "relative/bin", str(tmp_path / "missing"), str(executable_dir)]),
    )
    assert gitguard.git_executable() == str(program)
    monkeypatch.setenv("PATH", os.pathsep.join(["", "."]))
    assert gitguard.git_executable() is None


def test_shape_check_requires_the_tag_rows_reference_to_their_memory() -> None:
    """memory_tags keeps its primary key but loses REFERENCES ... ON DELETE CASCADE."""
    connection = sqlite3.connect(":memory:")
    try:
        loose = schema.CURRENT_DDL.replace(" REFERENCES memories(id) ON DELETE CASCADE", "")
        connection.executescript(loose)
        with pytest.raises(RepositoryError, match="does not match schema 2.0"):
            schema.check_shape(connection, schema.CURRENT_VERSION)
        complete = sqlite3.connect(":memory:")
        complete.executescript(schema.CURRENT_DDL)
        schema.check_shape(complete, schema.CURRENT_VERSION)
        complete.close()
    finally:
        connection.close()


def test_central_directory_check_refuses_malformed_end_records(tmp_path: Path) -> None:
    import io
    import struct

    def check(tail: bytes) -> None:
        archive_module.check_central_directory(io.BytesIO(b"x" * 64 + tail))

    eocd = struct.Struct("<4s4H2LH")
    with pytest.raises(LifecycleError, match="invalid or damaged"):
        check(b"no end record here")
    with pytest.raises(LifecycleError, match="invalid or damaged"):
        check(b"PK\x05\x06\x00")  # cut short
    zip64 = eocd.pack(b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    with pytest.raises(LifecycleError, match="unexpected, duplicate, or missing"):
        check(zip64)  # markers without a ZIP64 record: zipfile counts 65535 entries
    for offset in (10, 10**9):  # a locator pointing outside the file
        locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, offset, 1)
        # Refused either way; which message depends on the Python patch release,
        # because the check uses zipfile's own reader (newer ones reject the bad
        # locator, older ones fall back to the classic record's 65535 entries).
        with pytest.raises(LifecycleError, match="invalid or damaged|unexpected, duplicate"):
            check(locator + zip64)
    oversized = eocd.pack(b"PK\x05\x06", 0, 0, 3, 3, 100_000, 0, 0)
    with pytest.raises(LifecycleError, match="unsafe member"):
        check(oversized)
    with pytest.raises(LifecycleError, match="could not be read"):
        archive_module.verify_archive(tmp_path / "missing.zip")


def test_read_only_lock_fallback_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import diarist.locking as locking

    storage = tmp_path / "storage"
    storage.mkdir()

    def denied(path: object, flags: int, *args: object) -> int:
        if flags & os.O_CREAT:
            raise OSError(errno.EROFS, "read-only")
        raise OSError(errno.EIO, "io")

    monkeypatch.setattr(locking.os, "open", denied)
    with pytest.raises(RepositoryError, match="operation lock"):
        locking.VaultLock(storage, exclusive=False, timeout=0).acquire()

    def missing(path: object, flags: int, *args: object) -> int:
        if flags & os.O_CREAT:
            raise OSError(errno.EACCES, "denied")
        raise FileNotFoundError(errno.ENOENT, "gone")

    monkeypatch.setattr(locking.os, "open", missing)
    with pytest.raises(RepositoryError, match="no lock file"):
        locking.VaultLock(storage, exclusive=False, timeout=0).acquire()


def test_legacy_layouts_need_their_keys_and_tag_reference(tmp_path: Path) -> None:
    from tests.helpers import copy_fixture

    root = copy_fixture("schema-1.1", tmp_path / "project")
    database = repository_dir(root) / "context.db"
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript(
            """
            PRAGMA foreign_keys = OFF;
            CREATE TABLE loose_tags (memory_id TEXT NOT NULL, tag_token TEXT NOT NULL,
                                     PRIMARY KEY (memory_id, tag_token));
            INSERT INTO loose_tags SELECT * FROM memory_tags;
            DROP TABLE memory_tags;
            ALTER TABLE loose_tags RENAME TO memory_tags;
            """
        )
        with pytest.raises(RepositoryError, match="recognized 1.x layout"):
            schema.check_shape(connection, (1, 1))
        connection.executescript(
            """
            CREATE TABLE loose_project (id INTEGER, project_id TEXT, name TEXT,
                                        root_path TEXT, created_at TEXT);
            INSERT INTO loose_project SELECT id, project_id, name, root_path, created_at
                FROM project;
            DROP TABLE project;
            ALTER TABLE loose_project RENAME TO project;
            """
        )
        with pytest.raises(RepositoryError, match="recognized 1.x layout"):
            schema.check_shape(connection, (1, 1))


def test_interrupts_are_not_held_back_off_the_main_thread() -> None:
    import threading

    entered: list[bool] = []

    def worker() -> None:
        with archive_module._uninterrupted():
            entered.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert entered == [True]


def test_layouts_written_by_the_first_1_1_0_build_are_accepted() -> None:
    """The first merged 1.1.0 build upgraded 1.0.0 vaults with these exact statements.

    They define the same tables as the current ones, written differently, and
    such vaults must keep opening.
    """
    statements = [
        "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)",
        "CREATE TABLE project ( id INTEGER PRIMARY KEY CHECK (id = 1), project_id TEXT NOT NULL "
        "UNIQUE, name TEXT NOT NULL, root_path TEXT NOT NULL, created_at TEXT NOT NULL )",
        "CREATE TABLE memories_v2 (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, sort_key TEXT "
        "NOT NULL, kind_token TEXT NOT NULL, payload BLOB NOT NULL)",
        'ALTER TABLE memories_v2 RENAME TO "memories"',
        "CREATE TABLE memory_tags (memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE "
        "CASCADE, tag_token TEXT NOT NULL, PRIMARY KEY (memory_id, tag_token))",
        "CREATE INDEX memories_sort_idx ON memories(sort_key DESC, id DESC)",
        "CREATE INDEX memories_kind_token_idx ON memories(kind_token)",
        "CREATE INDEX memory_tags_tag_token_idx ON memory_tags(tag_token)",
    ]
    connection = sqlite3.connect(":memory:")
    try:
        for statement in statements:
            connection.execute(statement)
        assert any(
            '"memories"' in str(row[0])
            for row in connection.execute("SELECT sql FROM sqlite_master WHERE name = 'memories'")
        )
        schema.check_shape(connection, schema.CURRENT_VERSION)
        connection.execute("DROP INDEX memories_kind_token_idx")
        connection.execute("CREATE INDEX memories_kind_token_idx ON memories(kind_token DESC)")
        with pytest.raises(RepositoryError, match="does not match schema 2.0"):
            schema.check_shape(connection, schema.CURRENT_VERSION)
    finally:
        connection.close()


def test_stale_temporary_directory_cleanup_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    from diarist.vault import discard_root_temp_dir, make_root_temp_dir

    root = tmp_path / "project"
    root.mkdir()
    long_ago = time.time() - 3600

    def age(directory: Path) -> None:
        for path in (directory, directory / ".operation.lock"):
            if path.exists():
                os.utime(path, (long_ago, long_ago))

    building = make_root_temp_dir(root)  # this process holds its lock
    abandoned = root / ".diarist.tmp-00000000000000000000000000000001"
    abandoned.mkdir(mode=0o700)
    (abandoned / ".operation.lock").write_bytes(b"")
    try:
        age(building)
        age(abandoned)
        assert lifecycle_module._remove_stale_root_temporaries(root) == [abandoned.name]
        assert building.exists() and not abandoned.exists()
        abandoned.mkdir(mode=0o700)
        age(abandoned)
        with monkeypatch.context() as context:
            context.setattr(fs, "remove_tree", _raise(OSError(errno.EACCES, "denied")))
            assert lifecycle_module._remove_stale_root_temporaries(root) == []
    finally:
        discard_root_temp_dir(building)
    assert not building.exists()


def test_restore_switch_removes_journal_files_of_the_old_database(project: Path) -> None:
    from diarist.vault import VaultPaths

    paths = VaultPaths(project)
    for suffix in ("-journal", "-wal", "-shm"):
        Path(f"{paths.db}{suffix}").write_bytes(b"not a journal")
    lifecycle_module._release_sidecars(paths)
    for suffix in ("-journal", "-wal", "-shm"):
        assert not Path(f"{paths.db}{suffix}").exists()


def test_verify_archive_refuses_damage_and_manifest_differences(
    project: Path, tmp_path: Path
) -> None:
    import zipfile

    from diarist.lifecycle import backup

    archive = tmp_path / "vault.zip"
    backup(project, archive)
    manifest = archive_module.verify_archive(archive)
    with pytest.raises(LifecycleError, match="not written correctly"):
        archive_module.verify_archive(archive, {**manifest, "memory_count": 99})

    with zipfile.ZipFile(archive) as bundle:
        members = {name: bundle.read(name) for name in bundle.namelist()}
    mismatched = tmp_path / "mismatched.zip"
    with zipfile.ZipFile(mismatched, "w") as bundle:
        for name, data in members.items():
            bundle.writestr(name, data + b"x" if name == "context.key" else data)
    with pytest.raises(LifecycleError, match="does not match its manifest"):
        archive_module.verify_archive(mismatched)

    damaged = tmp_path / "damaged.zip"
    raw = bytearray(archive.read_bytes())
    start = raw.find(b"SQLite format 3")
    raw[start + 100] ^= 0xFF
    damaged.write_bytes(bytes(raw))
    with pytest.raises(LifecycleError, match="invalid or damaged|does not match"):
        archive_module.verify_archive(damaged)


def test_central_directory_check_with_the_end_record_at_the_start() -> None:
    import io
    import struct

    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    with pytest.raises(LifecycleError, match="unexpected, duplicate, or missing"):
        archive_module.check_central_directory(io.BytesIO(eocd))


def test_installing_retries_a_rename_that_windows_refuses_briefly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import diarist.vault as vault_module

    source = tmp_path / "source"
    source.mkdir()
    real_rename = os.rename
    refusals = {"left": 2}

    def busy_then_free(src: object, dst: object) -> None:
        if refusals["left"]:
            refusals["left"] -= 1
            raise PermissionError(errno.EACCES, "in use")
        real_rename(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(vault_module.os, "rename", busy_then_free)
    monkeypatch.setattr(vault_module.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(vault_module.sys, "platform", "win32")
    vault_module._rename_directory(source, tmp_path / "installed")
    assert (tmp_path / "installed").is_dir() and refusals["left"] == 0

    monkeypatch.setattr(vault_module.sys, "platform", "linux")
    refusals["left"] = 1
    (tmp_path / "again").mkdir()
    with pytest.raises(PermissionError):
        vault_module._rename_directory(tmp_path / "again", tmp_path / "elsewhere")


def test_removing_a_file_or_a_tree_deeper_than_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    single = tmp_path / "single"
    single.write_bytes(b"x")
    fs.remove_tree(single)
    assert not single.exists()

    monkeypatch.setattr(fs, "MAX_TREE_DEPTH", 2)
    deep = tmp_path / "deep"
    (deep / "a" / "b" / "c" / "d").mkdir(parents=True)
    with pytest.raises(OSError) as refused:
        fs.remove_tree(deep)
    assert refused.value.errno == errno.ELOOP
    assert (deep / "a" / "b" / "c" / "d").is_dir()


def test_a_working_directory_that_cannot_be_locked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unsupported(self: VaultLock) -> None:
        raise RepositoryError("Unable to acquire the Diarist operation lock: not supported")

    monkeypatch.setattr(locking_module.VaultLock, "acquire", unsupported)
    with pytest.raises(RepositoryError, match="not supported"):
        vault_module.make_locked_dir(tmp_path / "required")
    optional = vault_module.make_locked_dir(tmp_path / "optional", lock_required=False)
    assert optional == tmp_path / "optional"
    assert (optional / fs.GITIGNORE_NAME).is_file()
    assert optional not in vault_module._BUILDING


def test_leftovers_that_cannot_be_made_ignored_are_still_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    leftover = root / f"{vault_module.LEGACY_PREVIOUS_PREFIX}1"
    leftover.mkdir()

    def read_only(directory: Path) -> bool:
        raise OSError(errno.EROFS, "read-only file system")

    monkeypatch.setattr(fs, "ensure_self_ignoring", read_only)
    result = status(root)
    assert result["interrupted_restore"] == [leftover.name]
    assert "verify" in result["repair"]
    with pytest.raises(RecoveryRequiredError) as recovery:
        fetch_state(root)
    assert leftover.name in str(recovery.value)
    assert result["repair"] in str(recovery.value)
    with pytest.raises(RecoveryRequiredError, match="interrupted restore"):
        vault_module.refuse_legacy_leftovers(root)


def test_a_busy_working_directory_lock_is_never_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only "locks are not supported" lets a backup work unlocked; "busy" never does."""

    def busy(self: VaultLock) -> None:
        raise VaultBusyError("Diarist is busy")

    monkeypatch.setattr(locking_module.VaultLock, "acquire", busy)
    with pytest.raises(VaultBusyError):
        vault_module.make_locked_dir(tmp_path / "optional", lock_required=False)


def test_search_tokens_are_plain_hmac_sha256() -> None:
    """Tokens are HMAC-SHA-256 hex digests, whichever library computes them."""
    import hashlib
    import hmac

    from diarist import crypto

    key = bytes(range(32))
    expected = hmac.new(key, b"kind\x00decision", hashlib.sha256).hexdigest()
    assert crypto._hmac_sha256_hex(key, b"kind\x00decision") == expected
