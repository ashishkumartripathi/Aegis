"""Payload encryption for cross-device sync.

Sync moves policy files, guardian evidence and approval diffs between a
workstation and a phone. None of that is safe to post as plain JSON, so every
change row is stored and transported as a Fernet token.

Key model: **one workspace key per pairing group**, not one key per device. A
phone that pairs with a laptop must be able to read changes the laptop pushed
before it existed, and a per-device key would make the journal unreadable to
everyone else. The workspace key is generated once, embedded in the pairing QR
(out-of-band, seen only by the scanning camera) and then stored on each device in
the OS keychain via ``backend.ai.vault``.

Revoking a device stops its token from authenticating. It does **not** re-key the
workspace, so a revoked device that kept the key could still read old ciphertext
it already had. That trade-off is deliberate and documented in the README: re-key
the workspace if a device is lost rather than merely revoked.
"""

from __future__ import annotations

import base64
import json
import secrets
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: Binds derived keys to this protocol version, so a future format change cannot
#: silently reuse keys derived under the old one.
KDF_INFO = b"codeguard-sync-v1"
KDF_SALT = b"codeguard-sync-salt-v1"


class SyncCryptoError(RuntimeError):
    """A payload could not be encrypted or decrypted."""


def new_workspace_secret() -> str:
    """Return a fresh 32-byte workspace secret, url-safe encoded for a QR payload."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def derive_fernet(secret: str) -> Fernet:
    """Derive a Fernet instance from a workspace secret via HKDF-SHA256."""
    if not secret:
        raise SyncCryptoError("a workspace secret is required")
    try:
        raw = base64.urlsafe_b64decode(secret.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - any decoding failure means "bad secret"
        raise SyncCryptoError("workspace secret is not valid base64") from exc
    if len(raw) < 16:
        raise SyncCryptoError("workspace secret is too short")

    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=KDF_SALT,
        info=KDF_INFO,
    ).derive(raw)
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_payload(secret: str, payload: dict[str, Any]) -> str:
    """Encrypt a JSON-serialisable payload into an opaque token."""
    token = derive_fernet(secret).encrypt(
        json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
    )
    return token.decode("ascii")


def decrypt_payload(secret: str, token: str) -> dict[str, Any]:
    """Decrypt a token produced by :func:`encrypt_payload`."""
    try:
        raw = derive_fernet(secret).decrypt(token.encode("ascii"))
    except InvalidToken as exc:
        raise SyncCryptoError("payload could not be decrypted with this workspace key") from exc
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise SyncCryptoError("payload must be a JSON object")
    return data


def fingerprint(secret: str) -> str:
    """Short, non-reversible identifier for a workspace key (shown in the UI)."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(secret.encode("ascii"))
    return digest.finalize().hex()[:12]
