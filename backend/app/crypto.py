"""Encryption at rest.

* Files (originals and exports): AES-256-GCM with a random 256-bit data key per file. The data key is wrapped
  (encrypted) with a key-encryption key derived from DATA_ENCRYPTION_KEY and stored next to the blob. Deleting the
  wrapped key makes the ciphertext permanently unreadable ("crypto-shredding").
* Fields (finding text and context): Fernet (AES-128-CBC + HMAC-SHA256) with a key derived from the same master key.

DATA_ENCRYPTION_KEY may hold several comma-separated keys ("new,old"): new data is always encrypted with the first,
older data stays readable with the others. Development without a key falls back to one derived from JWT_SECRET_KEY;
production refuses to start without DATA_ENCRYPTION_KEY.

This is application-level encryption at rest. It protects stored data from someone who obtains the database or
the storage volume without the key. It is NOT end-to-end encryption: the server decrypts documents to scan and
redact them.
"""

from __future__ import annotations

import base64
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings

FIELD_PREFIX = "enc:v1:"
WRAP_PREFIX = "wk:v1:"


class DecryptionError(Exception):
    pass


def _derive(material: str, purpose: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"privacylens-v1", info=purpose).derive(
        material.encode("utf-8")
    )


def _master_keys() -> list[str]:
    s = get_settings()
    keys = [k.strip() for k in (s.data_encryption_key or "").split(",") if k.strip()]
    return keys or [s.jwt_secret_key]


@lru_cache(maxsize=8)
def _fernet(material: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_derive(material, b"fields")))


@lru_cache(maxsize=8)
def _kek(material: str) -> AESGCM:
    return AESGCM(_derive(material, b"key-wrapping"))


# --------------------------------------------------------------------------- fields


def encrypt_text(value: str) -> str:
    return FIELD_PREFIX + _fernet(_master_keys()[0]).encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_text(token: str) -> str:
    if not token:
        return ""
    if not token.startswith(FIELD_PREFIX):
        raise DecryptionError("unexpected field format")
    try:
        fernet = MultiFernet([_fernet(k) for k in _master_keys()])
        return fernet.decrypt(token[len(FIELD_PREFIX) :].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise DecryptionError("cannot decrypt (wrong DATA_ENCRYPTION_KEY?)") from exc


# --------------------------------------------------------------------------- files (envelope encryption)


def _wrap(data_key: bytes) -> str:
    nonce = os.urandom(12)
    wrapped = _kek(_master_keys()[0]).encrypt(nonce, data_key, b"privacylens-dek")
    return WRAP_PREFIX + base64.b64encode(nonce + wrapped).decode("ascii")


def _unwrap(token: str) -> bytes:
    if not token.startswith(WRAP_PREFIX):
        raise DecryptionError("unexpected key format")
    raw = base64.b64decode(token[len(WRAP_PREFIX) :])
    nonce, wrapped = raw[:12], raw[12:]
    for material in _master_keys():
        try:
            return _kek(material).decrypt(nonce, wrapped, b"privacylens-dek")
        except Exception:  # noqa: S112 - try the next configured key
            continue
    raise DecryptionError("cannot unwrap the file key (wrong DATA_ENCRYPTION_KEY?)")


def encrypt_blob(plaintext: bytes, associated: bytes) -> tuple[str, bytes, bytes]:
    """Returns (wrapped data key, nonce, ciphertext). ``associated`` binds the ciphertext to its blob id."""
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, associated)
    return _wrap(data_key), nonce, ciphertext


def decrypt_blob(wrapped_key: str, nonce: bytes, ciphertext: bytes, associated: bytes) -> bytes:
    data_key = _unwrap(wrapped_key)
    try:
        return AESGCM(data_key).decrypt(nonce, ciphertext, associated)
    except Exception as exc:
        raise DecryptionError("file integrity check failed") from exc


def clear_caches() -> None:
    _fernet.cache_clear()
    _kek.cache_clear()
