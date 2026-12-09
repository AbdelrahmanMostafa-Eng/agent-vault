"""Exercise the directory rename using original vaults, real locks and process death."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from diarist import cli, fs
from diarist.locking import DEFAULT_TIMEOUT, lock_timeout
from tests.helpers import REPO, cli_env, copy_fixture, hold_vault_lock, run_cli, tree_digest
from tests.test_crash_safety import CRASHED, INTERRUPTED, crash_points, drive


@pytest.mark.parametrize("case", ["schema-1.0", "schema-1.1", "hot-wal"])
def test_original_vault_keeps_its_schema_and_memories(tmp_path: Path, case: str) -> None:
    root = copy_fixture(case, tmp_path / "project")
    old = root / ".agentvault"
    before = run_cli("fetch", str(root))
    assert before.returncode == 0 and json.loads(before.stdout)["memories"]
    assert run_cli("init", str(root)).returncode == 1
    assert old.is_dir() and not (root / ".diarist").exists()
    version = json.loads(run_cli("status", str(root)).stdout)["schema_version"]
    result = run_cli("migrate-name", str(root))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["schema_version"] == version
    assert not old.exists() and (root / ".diarist").is_dir()
    assert run_cli("fetch", str(root)).stdout == before.stdout
    assert json.loads(run_cli("migrate-name", str(root)).stdout)["status"] == "already-current"


@pytest.mark.parametrize(("mode", "exit_code"), [("crash", CRASHED), ("interrupt", INTERRUPTED)])
def test_name_migration_can_resume_at_every_step(tmp_path: Path, mode: str, exit_code: int) -> None:
    probe = copy_fixture("schema-1.0", tmp_path / "probe")
    points = crash_points(["migrate-name", str(probe)])
    for i, step in enumerate(points):
        root = copy_fixture("schema-1.0", tmp_path / str(i))
        before = run_cli("fetch", str(root))
        assert before.returncode == 0
        result = drive(mode, "migrate-name", str(root), step=step)
        assert result.returncode == exit_code, (result.stderr, step)
        assert (root / ".agentvault").exists() != (root / ".diarist").exists()
        assert run_cli("migrate-name", str(root)).returncode == 0
        assert run_cli("fetch", str(root)).stdout == before.stdout


def test_both_names_refuse_all_commands_without_writes(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    (root / ".diarist").mkdir()
    snapshot = tree_digest(root)
    archive = str(tmp_path / "backup.zip")
    for args in (
        ["init"],
        ["status"],
        ["verify", "--repair"],
        ["migrate"],
        ["migrate-name"],
        ["rotate-key"],
        ["fetch"],
        ["forget", "memory-1", "--path"],
        ["record", "sample", "--path"],
        ["backup", archive, "--path"],
        ["restore", archive, "--force", "--path"],
    ):
        result = run_cli(*args, str(root))
        assert result.returncode == 1 and "Both .agentvault and .diarist" in result.stderr
        assert tree_digest(root) == snapshot
    assert not Path(archive).exists()


def test_missing_key_and_locked_vault_preserve_data(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    old = root / ".agentvault"
    with hold_vault_lock(old):
        before = tree_digest(old)
        result = run_cli("migrate-name", str(root), env={"DIARIST_LOCK_TIMEOUT": "0"})
        assert result.returncode == 1 and "busy" in result.stderr
        assert tree_digest(old) == before
    (old / "context.key").rename(tmp_path / "saved-fixture.key")
    before = tree_digest(old)
    assert run_cli("migrate-name", str(root)).returncode == 1
    assert tree_digest(old) == before and not (root / ".diarist").exists()


def test_simultaneous_migrations_keep_one_complete_vault(tmp_path: Path) -> None:
    root = copy_fixture("schema-1.1", tmp_path / "project")
    before = run_cli("fetch", str(root))
    assert before.returncode == 0
    args = [sys.executable, "-m", "diarist", "migrate-name", str(root)]
    with subprocess.Popen(args, env=cli_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as a:
        b = subprocess.run(args, env=cli_env(), capture_output=True, timeout=60)
        a_out, a_err = a.communicate(timeout=60)
    outcomes = [(a.returncode, a_out, a_err), (b.returncode, b.stdout, b.stderr)]
    assert any(code == 0 and json.loads(out)["status"] == "renamed" for code, out, _ in outcomes)
    for code, out, err in outcomes:
        if code:
            assert code == 1 and b"Traceback" not in err and not out
    assert not (root / ".agentvault").exists()
    assert run_cli("migrate-name", str(root)).returncode == 0
    assert run_cli("fetch", str(root)).stdout == before.stdout


def test_atomic_move_preserves_even_an_empty_destination(tmp_path: Path) -> None:
    source, dest = tmp_path / "old", tmp_path / "new"
    source.mkdir()
    dest.mkdir()
    before = dest.stat()
    with pytest.raises(OSError):
        fs.rename_directory_new(source, dest)
    assert source.is_dir() and dest.stat().st_ino == before.st_ino


def test_git_ignores_old_and_new_vaults_and_copies(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    (tmp_path / ".gitignore").write_bytes((REPO / ".gitignore").read_bytes())
    for name in (".agentvault", ".diarist"):
        for suffix in ("", ".tmp-job", ".restore-job", ".previous-job"):
            copy = tmp_path / (name + suffix)
            copy.mkdir()
            marker = copy / "private-marker"
            marker.touch()
            subprocess.run(["git", "check-ignore", "-q", "--", marker], cwd=tmp_path, check=True)


def test_legacy_environment_and_alias(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DIARIST_LOCK_TIMEOUT", raising=False)
    monkeypatch.setenv("AGENT_VAULT_LOCK_TIMEOUT", "1.5")
    assert lock_timeout() == 1.5
    monkeypatch.setenv("DIARIST_LOCK_TIMEOUT", "2")
    assert lock_timeout() == 2
    monkeypatch.setenv("DIARIST_LOCK_TIMEOUT", "")
    assert lock_timeout() == DEFAULT_TIMEOUT
    monkeypatch.setattr(sys, "argv", ["agent-vault", "--version"])
    with pytest.raises(SystemExit) as exited:
        cli.deprecated_main()
    assert exited.value.code == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "diarist 2.0.0" and "deprecated" in captured.err
