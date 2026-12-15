"""Authenticated encryption (AES-256-GCM) for stored scanner integration credentials.

Credentials are encrypted before hitting PostgreSQL and are never returned to the frontend or
logged. The 256-bit key is derived from `VULNEX_CREDENTIALS_KEY` via SHA-256 (or a deterministic
development fallback derived from the database URL hash ONLY when no key is set, logged as a
warning in production).
"""

import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_LEN = 12
_VERSION = b"\x01"


class CredentialError(Exception):
    """Raised when stored credentials cannot be decrypted."""


def derive_key(secret: str) -> bytes:
    """Derive a 32-byte AES-256 key from a configured secret string."""
    return hashlib.sha256(f"vulnex-credentials-v1:{secret}".encode()).digest()


def encrypt_credentials(data: dict[str, Any], key: bytes) -> bytes:
    """Encrypt a credential dictionary as version || 12-byte nonce || AES-GCM ciphertext."""
    plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, _VERSION)
    return _VERSION + nonce + ct


def decrypt_credentials(blob: bytes | memoryview, key: bytes) -> dict[str, Any]:
    """Decrypt a stored credential blob."""
    raw = bytes(blob)
    if len(raw) < 1 + _NONCE_LEN + 16 or raw[:1] != _VERSION:
        raise CredentialError("Unsupported or corrupted credential envelope")
    nonce = raw[1 : 1 + _NONCE_LEN]
    ct = raw[1 + _NONCE_LEN :]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, _VERSION)
    except InvalidTag as exc:
        raise CredentialError(
            "Failed to decrypt stored credentials (wrong key or tampered)"
        ) from exc
    loaded = json.loads(plaintext.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise CredentialError("Decrypted credentials payload is not an object")
    return loaded
