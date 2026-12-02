"""Cross-device sync: pairing, encrypted journal, conflicts and remote approvals.

The interesting failures here are not "does it run" but:

* does a pairing code work exactly once,
* is anything readable stored on disk or put on the wire,
* does a stale edit lose to a newer one instead of silently overwriting it,
* does a phone's approval actually reach the workstation's guardian stream,
* does offline mode queue instead of raising.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from pathlib import Path

import pytest

from backend.config import get_settings
from backend.schemas.contracts import PairingCompleteRequest, SyncPushChange
from backend.storage.database import Database, default_db_path
from backend.sync import auth, engine
from backend.sync.crypto import SyncCryptoError, decrypt_payload, encrypt_payload

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def isolated_state(tmp_path: Path, monkeypatch):
    """Every test gets its own database and its own vault file."""
    monkeypatch.setenv("CODEGUARD_DB", str(tmp_path / "sync.db"))
    monkeypatch.setenv("CODEGUARD_VAULT_PATH", str(tmp_path / "vault.json"))
    monkeypatch.setenv("CODEGUARD_VAULT_BACKEND", "file")
    monkeypatch.delenv("CODEGUARD_OFFLINE_ONLY", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def db() -> Database:
    return Database(default_db_path())


@pytest.fixture
def paired(db: Database) -> dict:
    """A completed pairing, as a phone would experience it."""
    init = auth.create_pairing(db)
    done = auth.complete_pairing(db, PairingCompleteRequest(code=init.code, device_name="Pixel 9"))
    return {"init": init, "pair": done, "token": done.sync_token, "device_id": done.device.device_id}


def _change(entity: str, entity_id: str, secret: str, payload: dict, when: dt.datetime, origin: str):
    return SyncPushChange(
        entity=entity,
        entity_id=entity_id,
        payload=encrypt_payload(secret, payload),
        entity_updated_at=when,
        origin_device=origin,
    )


# -- pairing -----------------------------------------------------------------


def test_pairing_code_is_six_digits_and_single_use(db: Database) -> None:
    init = auth.create_pairing(db)
    assert len(init.code) == 6 and init.code.isdigit()
    assert init.qr_payload.startswith("codeguard://pair?code=")
    assert f"code={init.code}" in init.qr_payload
    assert "key=" in init.qr_payload

    first = auth.complete_pairing(db, PairingCompleteRequest(code=init.code))
    assert first.device.status == "active"
    assert first.sync_token.startswith(auth.TOKEN_PREFIX)

    with pytest.raises(auth.PairingError, match="already used"):
        auth.complete_pairing(db, PairingCompleteRequest(code=init.code))


@pytest.mark.parametrize("code", ["12345", "1234567", "abcdef", "", "  "])
def test_pairing_rejects_malformed_codes(db: Database, code: str) -> None:
    with pytest.raises(auth.PairingError):
        auth.complete_pairing(db, PairingCompleteRequest(code=code))


def test_expired_pairing_code_is_refused(db: Database) -> None:
    init = auth.create_pairing(db, ttl=dt.timedelta(seconds=-1))
    with pytest.raises(auth.PairingError, match="expired"):
        auth.complete_pairing(db, PairingCompleteRequest(code=init.code))


def test_pairing_code_secret_is_purged_after_use(db: Database) -> None:
    """The workspace key must not sit in SQLite after the code is spent."""
    init = auth.create_pairing(db)
    with db.connect() as connection:
        assert connection.execute(
            "SELECT secret FROM sync_pairing_codes WHERE code = ?", (init.code,)
        ).fetchone()["secret"]

    auth.complete_pairing(db, PairingCompleteRequest(code=init.code))

    with db.connect() as connection:
        row = connection.execute(
            "SELECT secret, consumed_at FROM sync_pairing_codes WHERE code = ?", (init.code,)
        ).fetchone()
    assert row["secret"] == ""
    assert row["consumed_at"]


def test_completed_device_can_authenticate_and_be_revoked(db: Database, paired: dict) -> None:
    device = auth.authenticate(db, paired["token"])
    assert device is not None and device["device_id"] == paired["device_id"]

    assert auth.revoke_device(db, paired["device_id"]) is True
    assert auth.authenticate(db, paired["token"]) is None
    assert auth.list_devices(db) == []
    assert [d.device_id for d in auth.list_devices(db, include_revoked=True)] == [paired["device_id"]]


def test_unknown_token_does_not_authenticate(db: Database) -> None:
    assert auth.authenticate(db, "cg_sync_not-a-real-token") is None
    assert auth.authenticate(db, "") is None


def test_token_is_hashed_in_the_database(db: Database, paired: dict) -> None:
    with db.connect() as connection:
        row = connection.execute(
            "SELECT token_hash FROM sync_devices WHERE device_id = ?", (paired["device_id"],)
        ).fetchone()
    assert row["token_hash"] != paired["token"]
    assert len(row["token_hash"]) == 64


# -- encryption --------------------------------------------------------------


def test_journal_rows_are_ciphertext(db: Database) -> None:
    engine.record_change(db, "policy", "root", {"fail_on": "high", "secret": "sk-live-123"})
    with db.connect() as connection:
        payload = connection.execute("SELECT payload FROM sync_changes").fetchone()["payload"]

    assert "fail_on" not in payload
    assert "sk-live-123" not in payload
    assert decrypt_payload(auth.workspace_secret(), payload)["fail_on"] == "high"


def test_wrong_workspace_key_cannot_decrypt() -> None:
    token = encrypt_payload("A" * 43 + "=", {"a": 1})
    with pytest.raises(SyncCryptoError):
        decrypt_payload("B" * 43 + "=", token)


def test_payload_round_trips_unicode_and_nested_data() -> None:
    secret = "C" * 43 + "="
    payload = {"note": "approved \u2014 ✓", "nested": {"paths": ["a/b.py", "c/d.py"]}}
    assert decrypt_payload(secret, encrypt_payload(secret, payload)) == payload


# -- delta sync --------------------------------------------------------------


def test_cursor_advances_per_change(db: Database) -> None:
    assert engine.latest_cursor(db) == 0
    first = engine.record_change(db, "policy", "root", {"v": 1})
    second = engine.record_change(db, "baseline", "root", {"v": 2})
    assert (first, second) == (1, 2)
    assert engine.latest_cursor(db) == 2


def test_pull_returns_only_newer_changes(db: Database) -> None:
    engine.record_change(db, "policy", "a", {"v": 1})
    cursor = engine.latest_cursor(db)
    engine.record_change(db, "policy", "b", {"v": 2})

    page = engine.pull(db, cursor)
    assert [change.entity_id for change in page.changes] == ["b"]
    assert page.cursor == cursor + 1
    assert page.offline is False

    empty = engine.pull(db, page.cursor)
    assert empty.changes == []
    assert empty.cursor == page.cursor


def test_push_applies_a_newer_change(db: Database, paired: dict) -> None:
    secret = auth.workspace_secret()
    engine.record_change(db, "policy", "root", {"fail_on": "high"})

    newer = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)
    result = engine.push(
        db,
        [_change("policy", "root", secret, {"fail_on": "critical"}, newer, paired["device_id"])],
        device_id=paired["device_id"],
    )
    assert (result.applied, result.rejected, result.conflicts) == (1, 0, [])

    latest = engine.pull(db, 0).changes[-1]
    assert decrypt_payload(secret, latest.payload)["fail_on"] == "critical"


def test_push_rejects_a_stale_change(db: Database, paired: dict) -> None:
    """Last write wins: an edit from an offline device must not clobber a newer one."""
    secret = auth.workspace_secret()
    engine.record_change(db, "policy", "root", {"fail_on": "critical"})

    older = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)
    result = engine.push(
        db,
        [_change("policy", "root", secret, {"fail_on": "low"}, older, paired["device_id"])],
        device_id=paired["device_id"],
    )
    assert result.applied == 0
    assert result.conflicts == ["policy:root:stale"]


def test_push_rejects_an_unknown_entity(db: Database, paired: dict) -> None:
    secret = auth.workspace_secret()
    change = _change(
        "not_a_table", "x", secret, {"v": 1}, dt.datetime.now(dt.timezone.utc), paired["device_id"]
    )
    result = engine.push(db, [change], device_id=paired["device_id"])
    assert result.applied == 0
    assert result.conflicts == ["not_a_table:x:unknown-entity"]


def test_push_rejects_undecryptable_payload(db: Database, paired: dict) -> None:
    change = SyncPushChange(
        entity="policy",
        entity_id="root",
        payload=encrypt_payload("Z" * 43 + "=", {"v": 1}),
        entity_updated_at=dt.datetime.now(dt.timezone.utc),
    )
    result = engine.push(db, [change], device_id=paired["device_id"])
    assert result.applied == 0
    assert result.conflicts == ["policy:root:undecryptable"]


# -- approval gates ----------------------------------------------------------


def test_gate_registration_is_journalled_and_pending(db: Database) -> None:
    gate = engine.register_approval_gate(
        db,
        event_id="evt-1",
        agent="claude-code",
        tool_name="write_file",
        risk_level="high",
        reason="writes outside tests/",
        target_file="app/main.py",
        diff="--- a/app/main.py\n+++ b/app/main.py",
    )
    assert gate.status == "pending"
    assert [g.event_id for g in engine.list_approvals(db)] == ["evt-1"]
    entities = [change.entity for change in engine.pull(db, 0).changes]
    assert "approval" in entities


def test_remote_decision_updates_the_gate_and_the_stream(db: Database, paired: dict) -> None:
    engine.register_approval_gate(
        db,
        event_id="evt-2",
        agent="cursor",
        tool_name="run_command",
        risk_level="high",
        reason="git push --force",
    )

    gate = engine.decide_approval(
        db, "evt-2", "block", device_id=paired["device_id"], note="not during code freeze"
    )
    assert gate.status == "blocked"
    assert gate.decided_by == paired["device_id"]
    assert gate.note == "not during code freeze"

    stream = db.list_guardian_events(limit=5)
    assert stream[0]["decision"] == "block"
    assert stream[0]["hook"] == "remote_approval"
    assert paired["device_id"] in stream[0]["agent"]

    with pytest.raises(ValueError, match="already blocked"):
        engine.decide_approval(db, "evt-2", "approve", device_id=paired["device_id"])


def test_deciding_an_unknown_gate_raises_lookup_error(db: Database) -> None:
    with pytest.raises(LookupError):
        engine.decide_approval(db, "nope", "approve")


def test_deciding_with_a_bad_verdict_is_rejected(db: Database) -> None:
    engine.register_approval_gate(
        db, event_id="evt-3", agent="a", tool_name="t", risk_level="low", reason="r"
    )
    with pytest.raises(ValueError, match="approve"):
        engine.decide_approval(db, "evt-3", "maybe")


def test_diff_preview_is_bounded_and_real(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print(1)\n", encoding="utf-8")
    diff = engine.build_diff_preview(tmp_path, "app.py", "print(2)\n")
    assert "-print(1)" in diff and "+print(2)" in diff

    huge = engine.build_diff_preview(tmp_path, "app.py", "x\n" * 10_000)
    assert len(huge) <= engine.MAX_DIFF_CHARS


# -- offline behaviour -------------------------------------------------------


def test_offline_mode_queues_without_raising(db: Database) -> None:
    """CODEGUARD_OFFLINE_ONLY=true is the default: sync must be a quiet no-op."""
    assert get_settings().offline_only is True
    engine.record_change(db, "policy", "root", {"v": 1})

    result = engine.sync_now(db)
    assert result["offline"] is True
    assert result["queued"] == 1
    assert result["sent"] == 0

    status = engine.sync_status(db)
    assert status.offline_only is True
    assert status.last_sync_at is None


def test_sync_now_flushes_when_network_is_allowed(db: Database, monkeypatch) -> None:
    engine.record_change(db, "policy", "root", {"v": 1})
    monkeypatch.setenv("CODEGUARD_OFFLINE_ONLY", "false")
    get_settings.cache_clear()

    result = engine.sync_now(db)
    assert result["offline"] is False
    assert result["sent"] == 1
    assert engine.sync_status(db).last_sync_at is not None


def test_status_counts_devices_and_pending_gates(db: Database, paired: dict) -> None:
    engine.register_approval_gate(
        db, event_id="evt-9", agent="a", tool_name="t", risk_level="high", reason="r"
    )
    status = engine.sync_status(db)
    assert status.paired_devices == 1
    assert status.pending_approvals == 1
    assert status.cursor == engine.latest_cursor(db)
    assert status.workspace_fingerprint == auth.workspace_fingerprint()


# -- migration ---------------------------------------------------------------


def test_alembic_upgrade_and_downgrade_are_clean(tmp_path: Path, monkeypatch) -> None:
    from alembic import command
    from alembic.config import Config

    target = tmp_path / "migrated.db"
    monkeypatch.setenv("CODEGUARD_DB", str(target))
    get_settings.cache_clear()

    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "migrations"))

    def tables() -> set[str]:
        connection = sqlite3.connect(target)
        try:
            return {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        finally:
            connection.close()

    command.upgrade(config, "head")
    assert {"sync_devices", "sync_changes", "sync_pairing_codes", "approval_gates"} <= tables()

    command.downgrade(config, "0002_checkpoints_and_settings")
    assert not {"sync_devices", "sync_changes", "sync_pairing_codes", "approval_gates"} & tables()

    # Re-upgrade must be idempotent after the downgrade.
    command.upgrade(config, "head")
    assert "sync_changes" in tables()

    # The journal keeps an AUTOINCREMENT primary key, which is what makes the
    # cursor monotonic across restarts.
    connection = sqlite3.connect(target)
    try:
        sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='sync_changes'"
        ).fetchone()[0]
    finally:
        connection.close()
    assert "AUTOINCREMENT" in sql.upper()


# -- HTTP surface ------------------------------------------------------------


def test_api_pairing_push_pull_and_decide(api_client) -> None:
    init = api_client.post("/api/sync/pair/init").json()
    assert init["code"].isdigit()

    done = api_client.post(
        "/api/sync/pair/complete",
        json={"code": init["code"], "device_name": "iPhone", "device_kind": "mobile"},
    ).json()
    token = done["sync_token"]
    secret = done["workspace_secret"]
    assert done["device"]["kind"] == "mobile"

    headers = {"X-CodeGuard-Sync-Token": token}
    devices = api_client.get("/api/sync/devices", headers=headers).json()
    assert [d["name"] for d in devices] == ["iPhone"]

    push = api_client.post(
        "/api/sync/push",
        json={
            "changes": [
                {
                    "entity": "policy",
                    "entity_id": "root",
                    "op": "upsert",
                    "payload": encrypt_payload(secret, {"fail_on": "high"}),
                    "entity_updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                }
            ]
        },
        headers=headers,
    ).json()
    assert push["applied"] == 1

    pulled = api_client.get("/api/sync/pull?since=0", headers=headers).json()
    assert pulled["cursor"] >= 1
    # Every payload on the wire is still a Fernet token, never readable JSON.
    assert all(change["payload"].startswith("gAAAA") for change in pulled["changes"])


def test_api_decision_flows_through_the_gate(api_client) -> None:
    init = api_client.post("/api/sync/pair/init").json()
    token = api_client.post(
        "/api/sync/pair/complete", json={"code": init["code"], "device_name": "Tablet"}
    ).json()["sync_token"]

    # The workstation creates the gate (as its guardian hook would).
    from backend.storage.database import Database

    db = Database(api_client.db_path)
    engine.register_approval_gate(
        db,
        event_id="evt-api",
        agent="antigravity",
        tool_name="write_file",
        risk_level="high",
        reason="touches .env",
        diff="--- a/.env\n+++ b/.env",
    )

    pending = api_client.get("/api/sync/approvals", headers={"X-CodeGuard-Sync-Token": token}).json()
    assert [gate["event_id"] for gate in pending] == ["evt-api"]

    decided = api_client.post(
        "/api/sync/approvals/evt-api/decide",
        json={"decision": "approve", "note": "ok"},
        headers={"X-CodeGuard-Sync-Token": token},
    ).json()
    assert decided["status"] == "approved"

    again = api_client.post(
        "/api/sync/approvals/evt-api/decide",
        json={"decision": "block"},
        headers={"X-CodeGuard-Sync-Token": token},
    )
    assert again.status_code == 409

    missing = api_client.post(
        "/api/sync/approvals/does-not-exist/decide",
        json={"decision": "block"},
        headers={"X-CodeGuard-Sync-Token": token},
    )
    assert missing.status_code == 404


def test_api_rejects_a_bad_token(api_client) -> None:
    response = api_client.get(
        "/api/sync/devices", headers={"X-CodeGuard-Sync-Token": "cg_sync_bogus"}
    )
    assert response.status_code == 401


def test_api_revoked_device_token_stops_working(api_client) -> None:
    init = api_client.post("/api/sync/pair/init").json()
    done = api_client.post(
        "/api/sync/pair/complete", json={"code": init["code"], "device_name": "Old phone"}
    ).json()
    headers = {"X-CodeGuard-Sync-Token": done["sync_token"]}

    assert api_client.get("/api/sync/devices", headers=headers).status_code == 200
    assert api_client.delete(f"/api/sync/devices/{done['device']['device_id']}").status_code == 200
    assert api_client.get("/api/sync/devices", headers=headers).status_code == 401
