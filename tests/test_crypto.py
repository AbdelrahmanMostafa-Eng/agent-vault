"""Key files, key derivation and authenticated encryption (ported from test_agent_sync.py)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from agent_vault import fs
from agent_vault.crypto import (
    EncryptionError,
    create_key,
    decrypt,
    decrypt_payload,
    derive_keys,
    encrypt,
    encrypt_payload,
    index_token,
    key_fingerprint,
    load_key,
)
from tests.helpers import IS_WINDOWS

posix_only = pytest.mark.skipif(IS_WINDOWS, reason="POSIX permission bits")


def test_crypto_round_trip_and_invalid_ciphertext(tmp_path: Path) -> None:
    key_file = tmp_path / "context.key"
    create_key(key_file)
    key = load_key(key_file)
    assert decrypt(key, encrypt(key, "hello")) == "hello"
    with pytest.raises(EncryptionError):
        decrypt(key, b"not-fernet")
    if not IS_WINDOWS:
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600


@posix_only
def test_crypto_rejects_unsafe_key_and_symlink(tmp_path: Path) -> None:
    key_file = tmp_path / "context.key"
    create_key(key_file)
    key_file.chmod(0o644)
    with pytest.raises(EncryptionError, match="permissions"):
        load_key(key_file)
    key_file.chmod(0o600)
    link = tmp_path / "link.key"
    link.symlink_to(key_file)
    with pytest.raises(EncryptionError, match="symlink"):
        load_key(link)


def test_crypto_rejects_malformed_key(tmp_path: Path) -> None:
    key_file = tmp_path / "context.key"
    fs.write_new_file(key_file, b"not a key")
    with pytest.raises(EncryptionError, match="Invalid"):
        load_key(key_file)


def test_crypto_rejects_non_file_and_bad_key_input(tmp_path: Path) -> None:
    directory = tmp_path / "key-dir"
    directory.mkdir()
    with pytest.raises(EncryptionError, match="regular file"):
        load_key(directory)
    with pytest.raises(EncryptionError, match="encrypt"):
        encrypt(b"not-a-fernet-key", "secret")


def test_crypto_filesystem_failure_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key"
    create_key(key)
    # 1.0.0 called Path.stat; the key is now inspected through the open file
    # descriptor, so the failure is injected there.
    with monkeypatch.context() as context:
        context.setattr(fs.os, "fstat", lambda fd: (_ for _ in ()).throw(OSError("denied")))
        with pytest.raises(EncryptionError, match="Unable to inspect"):
            load_key(key)
    existing = tmp_path / "existing"
    existing.write_bytes(b"x")
    with pytest.raises(FileExistsError, match="already exists"):
        create_key(existing)


def test_key_validation_regular_file_and_stat_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "key-directory"
    directory.mkdir()
    with pytest.raises(EncryptionError, match="regular file"):
        load_key(directory)
    key = tmp_path / "key"
    create_key(key)
    with monkeypatch.context() as context:
        context.setattr(
            fs, "permission_problem", lambda *args: (_ for _ in ()).throw(OSError("denied"))
        )
        import agent_vault.crypto as crypto_module

        context.setattr(crypto_module.fs, "permission_problem", fs.permission_problem)
        with pytest.raises(EncryptionError, match="Unable to inspect"):
            load_key(key)
    assert load_key(key)


def test_remaining_key_and_storage_validation_branches(tmp_path: Path) -> None:
    directory = tmp_path / "directory-key"
    directory.mkdir()
    with pytest.raises(EncryptionError, match="regular file"):
        load_key(directory)
    file_path = tmp_path / "not-directory"
    file_path.write_text("x")
    with pytest.raises((FileExistsError, OSError)):
        fs.make_private_dir(file_path)
    with pytest.raises(EncryptionError, match="missing"):
        load_key(tmp_path / "absent.key")


@posix_only
def test_key_file_opened_without_following_a_swapped_symlink(tmp_path: Path) -> None:
    """The key is checked through its descriptor: a symlink is refused, not followed."""
    target = tmp_path / "target.key"
    create_key(target)
    link = tmp_path / "context.key"
    os.symlink(target, link)
    with pytest.raises(EncryptionError, match="symlink"):
        load_key(link)


def test_key_file_size_is_bounded(tmp_path: Path) -> None:
    oversized = tmp_path / "context.key"
    fs.write_new_file(oversized, b"A" * 4096)
    with pytest.raises(EncryptionError):
        load_key(oversized)


def test_subkeys_are_independent_and_deterministic(tmp_path: Path) -> None:
    key_file = tmp_path / "context.key"
    create_key(key_file)
    master = load_key(key_file)
    first, second = derive_keys(master), derive_keys(master)
    assert first.key_id == second.key_id == key_fingerprint(master)
    assert first.index_key not in master
    token = encrypt_payload(first.payload, "payload")
    assert decrypt_payload(second.payload, token) == "payload"
    with pytest.raises(EncryptionError):
        decrypt(master, token)
    assert index_token(first.index_key, "kind", "fact") != index_token(
        first.index_key, "tag", "fact"
    )
    with pytest.raises(ValueError):
        index_token(first.index_key, "other", "fact")


def test_index_tokens_treat_canonically_equivalent_tags_alike(tmp_path: Path) -> None:
    key_file = tmp_path / "context.key"
    create_key(key_file)
    keys = derive_keys(load_key(key_file))
    composed, decomposed = "café", "café"
    assert index_token(keys.index_key, "tag", composed) == index_token(
        keys.index_key, "tag", decomposed
    )
