"""Key files, key derivation and authenticated encryption.

Every cryptographic primitive comes from the ``cryptography`` package: Fernet
(AES-128-CBC with HMAC-SHA-256, encrypt-then-MAC) for payloads, HKDF-SHA-256
for subkeys and HMAC-SHA-256 for search tokens.

The key file (``context.key``) holds one 32-byte master secret in Fernet's
URL-safe base64 format, unchanged since 1.0.0. Schema 2.0 vaults never use the
master secret directly. HKDF derives independent subkeys from it:

* ``payload``  - the Fernet key that encrypts memory payloads;
* ``index``    - the HMAC key for kind and tag search tokens, with the token
  domain (``kind`` or ``tag``) bound into every token;
* ``key-id``   - a public 128-bit fingerprint stored in the database so that
  the vault can tell which key file belongs to which database.

Schema 1.x vaults (1.0.0 and earlier) used the master secret as both the
Fernet key and the HMAC key; the ``legacy_*`` helpers exist only to read and
migrate them.
"""

from __future__ import annotations

import base64
import binascii
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import fs
from .errors import EncryptionError, ValidationError


def _hmac_sha256_hex(key: bytes, message: bytes) -> str:
    mac = hmac.HMAC(key, hashes.SHA256())
    mac.update(message)
    return mac.finalize().hex()


KEY_MODE = fs.PRIVATE_FILE_MODE
MAX_KEY_FILE_BYTES = 1024
_HKDF_SALT = b"agent-vault/schema-2"
TOKEN_DOMAINS = ("kind", "tag")

__all__ = [
    "EncryptionError",
    "KeyMaterial",
    "create_key",
    "decrypt",
    "derive_keys",
    "encrypt",
    "generate_key",
    "index_token",
    "key_fingerprint",
    "load_key",
    "parse_key",
    "search_token",
]


def generate_key() -> bytes:
    """Return a new random master secret in key-file format."""
    return Fernet.generate_key()


def parse_key(data: bytes) -> bytes:
    """Validate key-file bytes and return the canonical master secret."""
    key = data.strip()
    try:
        Fernet(key)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EncryptionError("Invalid or unreadable encryption key") from exc
    return key


def create_key(key_path: Path) -> None:
    """Create a private key file atomically without overwriting an existing path."""
    parent = key_path.parent
    if not parent.exists():
        parent.mkdir(mode=fs.PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    fs.reject_link(parent, "encryption key directory")
    try:
        fs.write_new_file(key_path, generate_key())
    except FileExistsError as exc:
        raise FileExistsError(f"Encryption key already exists: {key_path}") from exc


def load_key(key_path: Path) -> bytes:
    """Load a key file after checking that it is private, regular and well formed."""
    try:
        fs.reject_link(key_path, "encryption key")
        data = fs.read_private_file(key_path, "encryption key", max_bytes=MAX_KEY_FILE_BYTES)
    except ValidationError as exc:
        message = str(exc)
        if "symlink" in message:
            raise EncryptionError("Encryption key must not be a symlink") from exc
        if "regular file" in message:
            raise EncryptionError("Encryption key must be a regular file") from exc
        raise EncryptionError("Invalid or unreadable encryption key") from exc
    except FileNotFoundError as exc:
        raise EncryptionError("Encryption key is missing") from exc
    except OSError as exc:
        raise EncryptionError("Unable to inspect encryption key") from exc
    except Exception as exc:  # RepositoryError from the filesystem layer
        raise EncryptionError("Unable to inspect encryption key") from exc
    try:
        problem = fs.permission_problem(key_path)
    except OSError as exc:
        raise EncryptionError("Unable to inspect encryption key") from exc
    if problem is not None:
        raise EncryptionError(
            f"Encryption key permissions are too broad ({problem}). Restrict the key, "
            "then consider rotate-key, because the key may have been read."
        )
    return parse_key(data)


def _hkdf(master: bytes, label: bytes) -> bytes:
    raw = base64.urlsafe_b64decode(master)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=label).derive(raw)


def key_fingerprint(master: bytes) -> str:
    """Return the public fingerprint (key id) of a master secret."""
    return _hkdf(master, b"key-id")[:16].hex()


@dataclass(frozen=True)
class KeyMaterial:
    """Subkeys derived from one master secret (schema 2.0)."""

    master: bytes
    payload: Fernet
    index_key: bytes
    key_id: str


def derive_keys(master: bytes) -> KeyMaterial:
    """Derive the independent schema 2.0 subkeys from a master secret."""
    payload_key = base64.urlsafe_b64encode(_hkdf(master, b"payload-encryption"))
    return KeyMaterial(
        master=master,
        payload=Fernet(payload_key),
        index_key=_hkdf(master, b"search-index"),
        key_id=key_fingerprint(master),
    )


def normalize_token_value(value: str) -> str:
    """Canonical form for token input: Unicode NFC, so equivalent spellings match."""
    return unicodedata.normalize("NFC", value)


def index_token(index_key: bytes, domain: str, value: str) -> str:
    """Return a keyed, domain-separated search token (schema 2.0)."""
    if domain not in TOKEN_DOMAINS:
        raise ValueError(f"unknown token domain: {domain}")
    message = (
        domain.encode("ascii")
        + b"\x00"
        + normalize_token_value(value).encode("utf-8", "surrogatepass")
    )
    return _hmac_sha256_hex(index_key, message)


def encrypt_payload(fernet: Fernet, plaintext: str) -> bytes:
    """Encrypt a payload string with authenticated encryption."""
    try:
        return fernet.encrypt(plaintext.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise EncryptionError("Unable to encrypt memory payload") from exc


def decrypt_payload(fernet: Fernet, token: bytes) -> str:
    """Authenticate and decrypt a payload."""
    try:
        return fernet.decrypt(token).decode("utf-8")
    except (InvalidToken, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise EncryptionError("Unable to decrypt memory payload") from exc


# --- Schema 1.x (Agent-Vault 1.0.0) scheme: read and migrate only -----------------


def encrypt(key: bytes, value: str) -> bytes:
    """Encrypt with the master secret directly (schema 1.x scheme)."""
    try:
        return Fernet(key).encrypt(value.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise EncryptionError("Unable to encrypt memory payload") from exc


def decrypt(key: bytes, value: bytes) -> str:
    """Decrypt with the master secret directly (schema 1.x scheme)."""
    try:
        return Fernet(key).decrypt(value).decode("utf-8")
    except (InvalidToken, TypeError, ValueError, UnicodeDecodeError) as exc:
        raise EncryptionError("Unable to decrypt memory payload") from exc


def search_token(key: bytes, value: str) -> str:
    """Schema 1.x search token: HMAC keyed by the master secret, no domain separation."""
    return _hmac_sha256_hex(key, value.encode("utf-8", "surrogatepass"))
