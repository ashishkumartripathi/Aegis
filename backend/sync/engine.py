"""Delta sync: an append-only encrypted journal with monotonic cursors.

Every shared entity is modelled as a row in ``sync_changes``. The table's
``seq`` (AUTOINCREMENT) is the cursor a device pulls with, which is the only
ordering two intermittently connected machines can agree on - timestamps lie as
soon as a laptop's clock drifts, and wall-clock ordering cannot express "I was
offline for a day and then pushed".

Writes are double-committed: the domain table (approval gates, guardian events,
checkpoints) *and* the journal. The domain table is what the workstation acts on;
the journal is what peers replicate. That split keeps a phone's approval from
needing to rewrite a local YAML file.

Conflict resolution is last-write-wins on ``entity_updated_at`` with the local
copy winning ties. A tie means two devices edited the same entity inside the same
instant, and letting the incoming change win would let two devices overwrite each
other in a loop. Rejecting the tie is boring and stable.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path
from typing import Any

from backend.config import get_settings
from backend.schemas.contracts import (
    ApprovalGate,
    GuardianEvent,
    SyncChange,
    SyncPullResponse,
    SyncPushChange,
    SyncPushResponse,
    SyncStatus,
)
from backend.storage.database import Database
from backend.sync import auth
from backend.sync.crypto import SyncCryptoError, decrypt_payload, encrypt_payload

#: Entities that may appear in the journal. Anything else is rejected by `push`
#: so a remote device cannot invent a table.
ENTITY_KINDS = frozenset({"policy", "baseline", "guardian_event", "approval", "checkpoint"})

LOCAL_DEVICE = "local-workstation"
MAX_PULL = 500
MAX_DIFF_CHARS = 4000
LAST_SYNC_META_KEY = "sync_last_sync"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime | None = None) -> str:
    return (moment or _now()).isoformat()


def _parse(value: str | None) -> datetime:
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# -- journal -----------------------------------------------------------------


def latest_cursor(db: Database) -> int:
    with db.connect() as connection:
        row = connection.execute("SELECT COALESCE(MAX(seq), 0) AS cursor FROM sync_changes").fetchone()
        return int(row["cursor"])


def record_change(
    db: Database,
    entity: str,
    entity_id: str,
    payload: dict[str, Any],
    *,
    origin_device: str = LOCAL_DEVICE,
    op: str = "upsert",
    updated_at: datetime | None = None,
) -> int:
    """Encrypt and append one change; returns its cursor."""
    if entity not in ENTITY_KINDS:
        raise ValueError(f"unknown sync entity: {entity}")
    token = encrypt_payload(auth.workspace_secret(), payload)
    with db.connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO sync_changes (entity, entity_id, op, payload, origin_device,
                                      entity_updated_at, applied_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (entity, entity_id, op, token, origin_device, _iso(updated_at), _iso()),
        ).lastrowid
    return int(cursor)


def pull(db: Database, since: int = 0, *, device_id: str = LOCAL_DEVICE, limit: int = MAX_PULL) -> SyncPullResponse:
    """Return journal rows after ``since``. Ciphertext only - never plaintext.

    No offline gate here on purpose. This function *is* the hub answering a
    request; if it refused to answer whenever ``CODEGUARD_OFFLINE_ONLY`` were set,
    a phone on the same LAN could never sync at all. Offline mode governs
    **outbound** calls, which live in :func:`sync_now`.
    """
    with db.connect() as connection:
        rows = connection.execute(
            "SELECT * FROM sync_changes WHERE seq > ? ORDER BY seq ASC LIMIT ?",
            (max(0, since), max(1, min(limit, MAX_PULL))),
        ).fetchall()

    changes = [
        SyncChange(
            seq=row["seq"],
            entity=row["entity"],
            entity_id=row["entity_id"],
            op=row["op"],
            payload=row["payload"],
            origin_device=row["origin_device"],
            entity_updated_at=datetime.fromisoformat(row["entity_updated_at"]),
        )
        for row in rows
    ]
    cursor = changes[-1].seq if changes else since
    if changes:
        auth.touch_cursor(db, device_id, cursor)
    return SyncPullResponse(changes=changes, cursor=cursor, offline=False)


def _latest_local(connection: sqlite3.Connection, entity: str, entity_id: str) -> sqlite3.Row | None:
    return connection.execute(
        """
        SELECT entity_updated_at, origin_device FROM sync_changes
        WHERE entity = ? AND entity_id = ?
        ORDER BY seq DESC LIMIT 1
        """,
        (entity, entity_id),
    ).fetchone()


def push(db: Database, changes: list[SyncPushChange], *, device_id: str = LOCAL_DEVICE) -> SyncPushResponse:
    """Merge incoming changes into the journal, last-write-wins.

    Inbound, so offline mode does not apply - see :func:`pull`.
    """
    secret = auth.workspace_secret()
    applied = 0
    rejected = 0
    conflicts: list[str] = []

    with db.connect() as connection:
        for change in changes:
            marker = f"{change.entity}:{change.entity_id}"

            if change.entity not in ENTITY_KINDS:
                rejected += 1
                conflicts.append(f"{marker}:unknown-entity")
                continue

            try:
                payload = decrypt_payload(secret, change.payload)
            except SyncCryptoError:
                rejected += 1
                conflicts.append(f"{marker}:undecryptable")
                continue

            local = _latest_local(connection, change.entity, change.entity_id)
            if local is not None and _parse(change.entity_updated_at.isoformat()) <= _parse(
                local["entity_updated_at"]
            ):
                rejected += 1
                conflicts.append(f"{marker}:stale")
                continue

            connection.execute(
                """
                INSERT INTO sync_changes (entity, entity_id, op, payload, origin_device,
                                          entity_updated_at, applied_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    change.entity,
                    change.entity_id,
                    change.op,
                    change.payload,
                    change.origin_device or device_id,
                    _iso(change.entity_updated_at),
                    _iso(),
                ),
            )
            _materialise(connection, change.entity, change.entity_id, change.op, payload)
            applied += 1

        cursor = connection.execute(
            "SELECT COALESCE(MAX(seq), 0) AS cursor FROM sync_changes"
        ).fetchone()["cursor"]

    return SyncPushResponse(
        applied=applied, rejected=rejected, conflicts=conflicts, cursor=int(cursor), offline=False
    )


def _materialise(
    connection: sqlite3.Connection, entity: str, entity_id: str, op: str, payload: dict[str, Any]
) -> None:
    """Project a journal row into the table the workstation actually queries."""
    if entity == "approval":
        if op == "delete":
            connection.execute("DELETE FROM approval_gates WHERE event_id = ?", (entity_id,))
            return
        connection.execute(
            """
            INSERT INTO approval_gates (event_id, session_id, agent, tool_name, target_file,
                                        risk_level, reason, diff, status, decided_by,
                                        decided_at, note, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                status = excluded.status,
                decided_by = excluded.decided_by,
                decided_at = excluded.decided_at,
                note = excluded.note
            """,
            (
                entity_id,
                payload.get("session_id"),
                payload.get("agent", "unknown"),
                payload.get("tool_name", ""),
                payload.get("target_file"),
                payload.get("risk_level", "medium"),
                payload.get("reason", ""),
                payload.get("diff", ""),
                payload.get("status", "pending"),
                payload.get("decided_by"),
                payload.get("decided_at"),
                payload.get("note", ""),
                payload.get("created_at", _iso()),
            ),
        )
    elif entity == "guardian_event":
        if op == "delete":
            connection.execute("DELETE FROM guardian_events WHERE event_id = ?", (entity_id,))
            return
        connection.execute(
            """
            INSERT OR IGNORE INTO guardian_events
                (event_id, session_id, agent, hook, tool_name, target_file, decision,
                 risk_level, reason, evidence_json, findings_count, latency_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entity_id,
                payload.get("session_id"),
                payload.get("agent", "unknown"),
                payload.get("hook", "PreToolUse"),
                payload.get("tool_name", ""),
                payload.get("target_file"),
                payload.get("decision", "warn"),
                payload.get("risk_level", "low"),
                payload.get("reason", ""),
                "[]",
                int(payload.get("findings_count", 0) or 0),
                float(payload.get("latency_ms", 0) or 0),
                payload.get("created_at", _iso()),
            ),
        )
    elif entity == "checkpoint":
        if op == "delete":
            connection.execute("DELETE FROM checkpoints WHERE checkpoint_id = ?", (entity_id,))
            return
        connection.execute(
            """
            INSERT OR IGNORE INTO checkpoints (checkpoint_id, workspace_path, label, file_count,
                                               total_bytes, snapshot_path, manifest_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, '[]', ?)
            """,
            (
                entity_id,
                payload.get("workspace_path", ""),
                payload.get("label", ""),
                int(payload.get("file_count", 0) or 0),
                int(payload.get("total_bytes", 0) or 0),
                payload.get("snapshot_path", ""),
                payload.get("created_at", _iso()),
            ),
        )
    # `policy` and `baseline` stay journal-only on purpose: applying a remote
    # YAML over the workstation's file is a deliberate local action, not something
    # a phone should trigger by syncing.


# -- approval gates ----------------------------------------------------------


def build_diff_preview(root: Path | str | None, target_file: str | None, new_content: str | None) -> str:
    """Unified diff for the approval card, bounded so a huge write cannot bloat the DB."""
    if not target_file or new_content is None:
        return ""
    previous = ""
    if root is not None:
        try:
            previous = (Path(root) / target_file).read_text(encoding="utf-8", errors="replace")
        except OSError:
            previous = ""
    diff = unified_diff(
        previous.splitlines(),
        str(new_content).splitlines(),
        fromfile=f"a/{target_file}",
        tofile=f"b/{target_file}",
        lineterm="",
    )
    return "\n".join(diff)[:MAX_DIFF_CHARS]


def register_approval_gate(
    db: Database,
    *,
    event_id: str,
    agent: str,
    tool_name: str,
    risk_level: str,
    reason: str,
    session_id: str | None = None,
    target_file: str | None = None,
    diff: str = "",
    created_at: datetime | None = None,
) -> ApprovalGate:
    """Create (or refresh) a pending gate and journal it for paired devices."""
    stamp = _iso(created_at)
    payload = {
        "event_id": event_id,
        "session_id": session_id,
        "agent": agent,
        "tool_name": tool_name,
        "target_file": target_file,
        "risk_level": risk_level,
        "reason": reason,
        "diff": diff,
        "status": "pending",
        "decided_by": None,
        "decided_at": None,
        "note": "",
        "created_at": stamp,
    }
    with db.connect() as connection:
        connection.execute(
            """
            INSERT INTO approval_gates (event_id, session_id, agent, tool_name, target_file,
                                        risk_level, reason, diff, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            ON CONFLICT(event_id) DO NOTHING
            """,
            (event_id, session_id, agent, tool_name, target_file, risk_level, reason, diff, stamp),
        )
        row = connection.execute(
            "SELECT * FROM approval_gates WHERE event_id = ?", (event_id,)
        ).fetchone()

    record_change(db, "approval", event_id, payload, updated_at=created_at or _now())
    return _gate_from_row(row)


def list_approvals(db: Database, status: str | None = "pending", limit: int = 50) -> list[ApprovalGate]:
    query = "SELECT * FROM approval_gates"
    params: list[Any] = []
    if status:
        query += " WHERE status = ?"
        params.append(status)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(max(1, min(limit, 200)))
    with db.connect() as connection:
        return [_gate_from_row(row) for row in connection.execute(query, params).fetchall()]


def _gate_from_row(row: sqlite3.Row) -> ApprovalGate:
    return ApprovalGate(
        event_id=row["event_id"],
        session_id=row["session_id"],
        agent=row["agent"],
        tool_name=row["tool_name"],
        target_file=row["target_file"],
        risk_level=row["risk_level"],
        reason=row["reason"],
        diff=row["diff"],
        status=row["status"],
        decided_by=row["decided_by"],
        decided_at=datetime.fromisoformat(row["decided_at"]) if row["decided_at"] else None,
        note=row["note"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def decide_approval(
    db: Database,
    event_id: str,
    decision: str,
    *,
    device_id: str = LOCAL_DEVICE,
    note: str = "",
) -> ApprovalGate:
    """Resolve a pending gate from any paired device and echo it into the stream."""
    if decision not in {"approve", "block"}:
        raise ValueError("decision must be 'approve' or 'block'")

    with db.connect() as connection:
        row = connection.execute(
            "SELECT * FROM approval_gates WHERE event_id = ?", (event_id,)
        ).fetchone()
        if row is None:
            raise LookupError(event_id)
        if row["status"] != "pending":
            raise ValueError(f"approval gate is already {row['status']}")

        status = "approved" if decision == "approve" else "blocked"
        stamp = _iso()
        connection.execute(
            "UPDATE approval_gates SET status = ?, decided_by = ?, decided_at = ?, note = ? "
            "WHERE event_id = ?",
            (status, device_id, stamp, note, event_id),
        )
        updated = connection.execute(
            "SELECT * FROM approval_gates WHERE event_id = ?", (event_id,)
        ).fetchone()

    gate = _gate_from_row(updated)

    # The workstation's guardian stream must show the remote decision next to the
    # local one, otherwise an operator watching the console sees a gate that never
    # resolves.
    db.save_guardian_event(
        GuardianEvent(
            event_id=f"{event_id}-remote",
            session_id=gate.session_id,
            agent=f"remote:{device_id}",
            hook="remote_approval",
            tool_name=gate.tool_name,
            target_file=gate.target_file,
            decision="allow" if decision == "approve" else "block",
            risk_level=gate.risk_level,
            reason=f"{status} remotely by {device_id}" + (f": {note}" if note else ""),
            evidence=[f"gate:{event_id}"],
            findings_count=0,
            latency_ms=0.0,
            created_at=_now(),
        )
    )
    record_change(
        db,
        "approval",
        event_id,
        gate.model_dump(mode="json"),
        origin_device=device_id,
    )
    return gate


# -- status / outbound tick --------------------------------------------------


def sync_status(db: Database) -> SyncStatus:
    settings = get_settings()
    with db.connect() as connection:
        devices = connection.execute(
            "SELECT COUNT(*) AS n FROM sync_devices WHERE status = 'active'"
        ).fetchone()["n"]
        pending = connection.execute(
            "SELECT COUNT(*) AS n FROM approval_gates WHERE status = 'pending'"
        ).fetchone()["n"]
        cursor = connection.execute(
            "SELECT COALESCE(MAX(seq), 0) AS cursor FROM sync_changes"
        ).fetchone()["cursor"]
        behind = connection.execute(
            "SELECT COALESCE(MIN(pull_cursor), 0) AS c FROM sync_devices WHERE status = 'active'"
        ).fetchone()["c"]
        stamp = connection.execute(
            "SELECT value FROM meta WHERE key = ?", (LAST_SYNC_META_KEY,)
        ).fetchone()

    queued = max(0, int(cursor) - int(behind)) if devices else int(cursor)
    return SyncStatus(
        paired_devices=int(devices),
        pending_approvals=int(pending),
        cursor=int(cursor),
        queued_changes=queued,
        offline_only=bool(settings.offline_only),
        workspace_fingerprint=auth.workspace_fingerprint(),
        last_sync_at=datetime.fromisoformat(stamp["value"]) if stamp else None,
    )


def sync_now(db: Database, *, device_id: str = LOCAL_DEVICE) -> dict[str, Any]:
    """Outbound tick.

    In offline mode this is a *successful no-op*: the journal keeps queueing and
    the caller gets counts, not an exception. That is the whole point of
    ``CODEGUARD_OFFLINE_ONLY`` - an air-gapped workstation must not surface sync
    failures on every launch.
    """
    status = sync_status(db)
    if status.offline_only:
        return {
            "offline": True,
            "queued": status.queued_changes,
            "sent": 0,
            "cursor": status.cursor,
        }

    stamp = _iso()
    with db.connect() as connection:
        connection.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (LAST_SYNC_META_KEY, stamp),
        )
    if not device_id.startswith("local"):
        auth.touch_cursor(db, device_id, status.cursor)
    return {
        "offline": False,
        "queued": 0,
        "sent": status.queued_changes,
        "cursor": status.cursor,
        "synced_at": stamp,
    }
