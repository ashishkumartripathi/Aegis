"""API-key storage for BYOK providers.

Preferred backend is the OS keychain (`keyring`: Keychain, Credential Manager,
Secret Service). Headless Linux and CI containers frequently have no D-Bus
session, so there is a fallback: a Fernet-encrypted ``~/.codeguard/vault.json``
whose key is derived from stable machine attributes.

What never happens: a key written to SQLite, to ``.codeguard.yaml``, to logs, or
returned to a caller in full. Only ``last4`` leaves this module.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import platform
import uuid
from pathlib import Path

SERVICE_NAME = "codeguard-ai"
VAULT_VERSION = 1
SALT = b"codeguard-vault-v1"
PBKDF2_ROUNDS = 200_000


class VaultError(RuntimeError):
    """Raised when a key cannot be stored or read safely."""


def vault_path() -> Path:
    override = os.environ.get("CODEGUARD_VAULT_PATH")
    return Path(override).expanduser() if override else Path.home() / ".codeguard" / "vault.json"


def mask_key(key: str | None) -> str | None:
    """Return the last four characters, the only part that is ever displayed."""
    if not key:
        return None
    return key[-4:]


def _machine_secret() -> bytes:
    """Derive a stable per-machine secret for the encrypted fallback.

    This protects against a stolen vault file being read on another machine. It is
    not a substitute for a hardware keychain, and the module docstring says so.
    """
    material = "|".join(
        [
            platform.node(),
            str(uuid.getnode()),
            getpass.getuser(),
            platform.system(),
            platform.machine(),
        ]
    )
    return hashlib.pbkdf2_hmac("sha256", material.encode("utf-8"), SALT, PBKDF2_ROUNDS)


def _fernet():
    from cryptography.fernet import Fernet

    key = base64.urlsafe_b64encode(hashlib.sha256(_machine_secret()).digest())
    return Fernet(key)


def _read_file() -> dict:
    path = vault_path()
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        raise VaultError(f"cannot read vault: {type(exc).__name__}") from exc
    keys = payload.get("keys")
    return keys if isinstance(keys, dict) else {}


def _write_file(keys: dict) -> None:
    path = vault_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": VAULT_VERSION, "keys": keys}, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows ignores POSIX modes
        pass


def _keyring():
    import keyring

    return keyring


def save_api_key(provider: str, api_key: str, *, backend: str = "auto") -> str:
    """Store a key and return its masked form."""
    if not api_key or not api_key.strip():
        raise VaultError("api_key is required")
    key = api_key.strip()

    if backend in {"auto", "keyring"}:
        try:
            _keyring().set_password(SERVICE_NAME, provider, key)
            return mask_key(key) or ""
        except Exception as exc:  # noqa: BLE001 - any keyring failure means "fall back"
            if backend == "keyring":
                raise VaultError(f"keyring unavailable: {type(exc).__name__}") from exc

    keys = _read_file()
    keys[provider] = _fernet().encrypt(key.encode("utf-8")).decode("ascii")
    _write_file(keys)
    return mask_key(key) or ""


def load_api_key(provider: str, *, backend: str = "auto") -> str | None:
    """Read a key back, transparently trying the keychain then the vault file."""
    if backend in {"auto", "keyring"}:
        try:
            value = _keyring().get_password(SERVICE_NAME, provider)
            if value:
                return value
        except Exception as exc:  # noqa: BLE001
            if backend == "keyring":
                raise VaultError(f"keyring unavailable: {type(exc).__name__}") from exc

    encrypted = _read_file().get(provider)
    if not encrypted:
        return None
    try:
        return _fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - wrong machine or corrupted vault
        raise VaultError("cannot decrypt the stored key on this machine") from exc


def delete_api_key(provider: str, *, backend: str = "auto") -> bool:
    """Remove a key from both backends; returns whether anything was removed."""
    removed = False
    if backend in {"auto", "keyring"}:
        try:
            if _keyring().get_password(SERVICE_NAME, provider):
                _keyring().delete_password(SERVICE_NAME, provider)
                removed = True
        except Exception:  # noqa: BLE001 - nothing stored in the keychain
            pass
    keys = _read_file()
    if provider in keys:
        keys.pop(provider)
        _write_file(keys)
        removed = True
    return removed


def configured_providers() -> list[str]:
    """Providers with a key in the encrypted vault (keychain entries are not enumerable portably)."""
    return sorted(_read_file().keys())
