"""Device pairing and identity for cross-device sync.

The workstation is the hub: it hands out short-lived pairing codes, accepts a
device, and issues that device a bearer token. Tokens are stored twice on
purpose - the plaintext in the OS keychain (``backend.ai.vault``) so an operator
can read or rotate it, and a SHA-256 of it in SQLite so every request can be
checked without touching the keychain.

What travels in the QR payload:

    codeguard://pair?code=482913&key=<workspace secret>&host=127.0.0.1:8000&v=1

The workspace secret is the only key material that crosses devices, and it does so
out-of-band (the camera), never over the sync API. A device that types the six
digits instead of scanning receives the same secret in the
``/api/sync/pair/complete`` response - which is why that call is the one place the
API expects to run over TLS or a trusted LAN.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.ai.vault import VaultError, delete_api_key, load_api_key, save_api_key
from backend.schemas.contracts import (
    PairingCompleteRequest,
    PairingCompleteResponse,
    PairingInitResponse,
    SyncDevice,
)
from backend.storage.database import Database
from backend.sync.crypto import fingerprint, new_workspace_secret

#: Pairing windows are short: a code is only useful while the QR is on screen.
PAIRING_TTL_SECONDS = 300
PAIRING_TTL = timedelta(seconds=PAIRING_TTL_SECONDS)

TOKEN_PREFIX = "cg_sync_"
WORKSPACE_KEY = "sync-workspace"
DEVICE_TOKEN_KEY = "sync-token:"


class PairingError(RuntimeError):
    """A pairing code was unknown, expired or already used."""


# -- vault -------------------------------------------------------------------


def _vault_backend() -> str:
    """`auto` in production (OS keychain first); tests pin `file` for isolation."""
    return os.environ.get("CODEGUARD_VAULT_BACKEND", "auto")


def _vault_store(name: str, value: str) -> None:
    save_api_key(name, value, backend=_vault_backend())


def _vault_load(name: str) -> str | None:
    try:
        return load_api_key(name, backend=_vault_backend())
    except VaultError:
        return None


def workspace_secret() -> str:
    """Return the workspace key, creating and storing it on first use."""
    existing = _vault_load(WORKSPACE_KEY)
    if existing:
        return existing
    secret = new_workspace_secret()
    _vault_store(WORKSPACE_KEY, secret)
    return secret


def workspace_fingerprint() -> str:
    """Short identifier shown in the UI so two devices can confirm they match."""
    return fingerprint(workspace_secret())


# -- helpers -----------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _server_url() -> str:
    host = os.environ.get("CODEGUARD_HOST", "127.0.0.1")
    port = os.environ.get("CODEGUARD_PORT", "8000")
    return f"http://{host}:{port}"


def _next_code(connection: sqlite3.Connection, now: datetime) -> str:
    """Six digits, unique among codes that are still valid."""
    for _ in range(50):
        code = f"{secrets.randbelow(1_000_000):06d}"
        row = connection.execute(
            "SELECT 1 FROM sync_pairing_codes WHERE code = ? AND consumed_at IS NULL AND expires_at > ?",
            (code, _iso(now)),
        ).fetchone()
        if row is None:
            return code
    raise PairingError("could not allocate a free pairing code")


def _device_from_row(row: sqlite3.Row) -> SyncDevice:
    return SyncDevice(
        device_id=row["device_id"],
        name=row["name"],
        kind=row["kind"],
        platform=row["platform"],
        status=row["status"],
        paired_at=datetime.fromisoformat(row["paired_at"]),
        last_seen_at=datetime.fromisoformat(row["last_seen_at"]) if row["last_seen_at"] else None,
        pull_cursor=row["pull_cursor"],
    )


# -- pairing -----------------------------------------------------------------


def create_pairing(db: Database, *, ttl: timedelta = PAIRING_TTL) -> PairingInitResponse:
    """Mint a single-use pairing code plus the QR payload that carries it."""
    now = _now()
    expires = now + ttl
    secret = workspace_secret()

    with db.connect() as connection:
        # Expired-but-unconsumed codes are dead weight; clear them first so the
        # six-digit space does not slowly fill with stale rows.
        connection.execute(
            "DELETE FROM sync_pairing_codes WHERE consumed_at IS NULL AND expires_at <= ?",
            (_iso(now),),
        )
        code = _next_code(connection, now)
        connection.execute(
            "INSERT INTO sync_pairing_codes (code, secret, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (code, secret, _iso(now), _iso(expires)),
        )

    server_url = _server_url()
    qr_payload = (
        f"codeguard://pair?code={code}&key={secret}&host={server_url.split('://', 1)[1]}&v=1"
    )
    return PairingInitResponse(
        code=code,
        qr_payload=qr_payload,
        expires_at=expires,
        workspace_fingerprint=fingerprint(secret),
        server_url=server_url,
    )


def complete_pairing(db: Database, request: PairingCompleteRequest) -> PairingCompleteResponse:
    """Consume a pairing code and register the device that presented it."""
    now = _now()
    code = request.code.strip()
    if not code.isdigit() or len(code) != 6:
        raise PairingError("pairing codes are six digits")

    with db.connect() as connection:
        row = connection.execute(
            "SELECT * FROM sync_pairing_codes WHERE code = ? AND consumed_at IS NULL",
            (code,),
        ).fetchone()
        if row is None:
            raise PairingError("unknown or already used pairing code")
        if datetime.fromisoformat(row["expires_at"]) <= now:
            raise PairingError("pairing code expired")

        # A code is single use: burning it here means a replayed request fails.
        connection.execute(
            "UPDATE sync_pairing_codes SET consumed_at = ?, secret = '' WHERE code = ?",
            (_iso(now), code),
        )

        device_id = f"dev-{secrets.token_hex(8)}"
        token = TOKEN_PREFIX + secrets.token_urlsafe(24)
        connection.execute(
            """
            INSERT INTO sync_devices (device_id, name, kind, platform, status, token_hash,
                                      paired_at, last_seen_at, pull_cursor)
            VALUES (?, ?, ?, ?, 'active', ?, ?, ?, 0)
            """,
            (
                device_id,
                request.device_name.strip() or "Paired device",
                request.device_kind,
                request.platform,
                _hash_token(token),
                _iso(now),
                _iso(now),
            ),
        )
        cursor = connection.execute(
            "SELECT COALESCE(MAX(seq), 0) AS cursor FROM sync_changes"
        ).fetchone()["cursor"]

    try:
        _vault_store(DEVICE_TOKEN_KEY + device_id, token)
    except VaultError:
        # Without a vault the token still works for this session; it just cannot
        # be re-read later. Never fail a pairing over a keychain quirk.
        pass

    with db.connect() as connection:
        device_row = connection.execute(
            "SELECT * FROM sync_devices WHERE device_id = ?", (device_id,)
        ).fetchone()

    return PairingCompleteResponse(
        device=_device_from_row(device_row),
        sync_token=token,
        workspace_secret=workspace_secret(),
        cursor=cursor,
    )


def list_devices(db: Database, *, include_revoked: bool = False) -> list[SyncDevice]:
    """Paired devices, newest first."""
    query = "SELECT * FROM sync_devices"
    if not include_revoked:
        query += " WHERE status = 'active'"
    query += " ORDER BY paired_at DESC"
    with db.connect() as connection:
        return [_device_from_row(row) for row in connection.execute(query).fetchall()]


def revoke_device(db: Database, device_id: str) -> bool:
    """Invalidate a device's token. The journal keeps whatever it already pulled."""
    with db.connect() as connection:
        row = connection.execute(
            "SELECT device_id FROM sync_devices WHERE device_id = ?", (device_id,)
        ).fetchone()
        if row is None:
            return False
        connection.execute(
            "UPDATE sync_devices SET status = 'revoked' WHERE device_id = ?", (device_id,)
        )
    try:
        delete_api_key(DEVICE_TOKEN_KEY + device_id, backend=_vault_backend())
    except VaultError:
        pass
    return True


# -- request authentication --------------------------------------------------


def authenticate(db: Database, token: str) -> dict[str, Any] | None:
    """Resolve a bearer token to its active device row."""
    if not token:
        return None
    digest = _hash_token(token)
    with db.connect() as connection:
        row = connection.execute(
            "SELECT * FROM sync_devices WHERE token_hash = ? AND status = 'active'", (digest,)
        ).fetchone()
        if row is None:
            return None
        # The lookup already matched on the hash; compare again in constant time
        # so a timing difference cannot be used to probe for valid hashes.
        if not hmac.compare_digest(row["token_hash"], digest):
            return None
        connection.execute(
            "UPDATE sync_devices SET last_seen_at = ? WHERE device_id = ?",
            (_iso(_now()), row["device_id"]),
        )
        return dict(row)


def touch_cursor(db: Database, device_id: str, cursor: int) -> None:
    """Remember how far a device has read, so `sync status` can report a lag."""
    if device_id.startswith("local"):
        return
    with db.connect() as connection:
        connection.execute(
            "UPDATE sync_devices SET pull_cursor = ?, last_seen_at = ? WHERE device_id = ?",
            (cursor, _iso(_now()), device_id),
        )
