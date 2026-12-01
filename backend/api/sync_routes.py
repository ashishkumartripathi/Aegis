"""HTTP surface for cross-device sync.

Authentication is deliberately two-tier:

* a paired device presents ``X-CodeGuard-Sync-Token`` and is scoped to its own
  cursor and identity;
* a loopback caller with no token is the workstation itself (the desktop webview,
  the CLI, the tests). It is trusted because reaching 127.0.0.1 already means
  local access - the same assumption the rest of the API makes.

Anything else is a 401. The pairing endpoints are the exception: ``pair/init`` is
local-only (it puts a live code on the caller's screen) and ``pair/complete`` is
authenticated by the code itself.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.schemas.contracts import (
    ApprovalDecisionRequest,
    ApprovalGate,
    PairingCompleteRequest,
    PairingCompleteResponse,
    PairingInitResponse,
    SyncDevice,
    SyncPullResponse,
    SyncPushRequest,
    SyncPushResponse,
    SyncStatus,
)
from backend.storage.database import Database
from backend.sync import auth, engine

LOCAL_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
LOCAL_DEVICE = engine.LOCAL_DEVICE

router = APIRouter(prefix="/api/sync", tags=["sync"])


def get_db(request: Request) -> Database:
    return request.app.state.db


def _caller(request: Request, db: Database) -> str:
    """Return the device id behind this request, or raise 401."""
    token = request.headers.get("x-codeguard-sync-token", "").strip()
    if token:
        device = auth.authenticate(db, token)
        if device is None:
            raise HTTPException(status_code=401, detail="unknown or revoked sync token")
        return device["device_id"]

    host = request.client.host if request.client else ""
    if host in LOCAL_HOSTS:
        return LOCAL_DEVICE
    raise HTTPException(status_code=401, detail="a paired sync token is required")


# -- pairing -----------------------------------------------------------------


@router.post("/pair/init", response_model=PairingInitResponse)
def pair_init(request: Request, db: Database = Depends(get_db)) -> PairingInitResponse:
    """Mint a six-digit code plus the `codeguard://pair` payload for the QR."""
    _caller(request, db)
    return auth.create_pairing(db)


@router.post("/pair/complete", response_model=PairingCompleteResponse)
def pair_complete(
    payload: PairingCompleteRequest, db: Database = Depends(get_db)
) -> PairingCompleteResponse:
    """Register the device that presented the code."""
    try:
        return auth.complete_pairing(db, payload)
    except auth.PairingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/devices", response_model=list[SyncDevice])
def list_devices(
    request: Request,
    include_revoked: bool = Query(default=False),
    db: Database = Depends(get_db),
) -> list[SyncDevice]:
    _caller(request, db)
    return auth.list_devices(db, include_revoked=include_revoked)


@router.delete("/devices/{device_id}")
def revoke_device(device_id: str, request: Request, db: Database = Depends(get_db)) -> dict:
    _caller(request, db)
    if not auth.revoke_device(db, device_id):
        raise HTTPException(status_code=404, detail="device not found")
    return {"revoked": device_id}


@router.get("/status", response_model=SyncStatus)
def sync_status(request: Request, db: Database = Depends(get_db)) -> SyncStatus:
    _caller(request, db)
    return engine.sync_status(db)


@router.post("/now")
def sync_now(request: Request, db: Database = Depends(get_db)) -> dict:
    """Outbound tick behind the "Sync now" button.

    Returns 200 with ``offline: true`` when the workstation is air-gapped: the
    button must report "queued", not throw.
    """
    device_id = _caller(request, db)
    return engine.sync_now(db, device_id=device_id)


# -- delta sync --------------------------------------------------------------


@router.post("/push", response_model=SyncPushResponse)
def push(
    payload: SyncPushRequest,
    request: Request,
    db: Database = Depends(get_db),
) -> SyncPushResponse:
    device_id = _caller(request, db)
    return engine.push(db, payload.changes, device_id=device_id)


@router.get("/pull", response_model=SyncPullResponse)
def pull(
    request: Request,
    since: int = Query(default=0, ge=0),
    limit: int = Query(default=engine.MAX_PULL, ge=1, le=engine.MAX_PULL),
    db: Database = Depends(get_db),
) -> SyncPullResponse:
    device_id = _caller(request, db)
    return engine.pull(db, since, device_id=device_id, limit=limit)


# -- approval gates ----------------------------------------------------------


@router.get("/approvals", response_model=list[ApprovalGate])
def list_approvals(
    request: Request,
    status: str | None = Query(default="pending"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Database = Depends(get_db),
) -> list[ApprovalGate]:
    _caller(request, db)
    return engine.list_approvals(db, status=status, limit=limit)


@router.post("/approvals/{event_id}/decide", response_model=ApprovalGate)
def decide_approval(
    event_id: str,
    payload: ApprovalDecisionRequest,
    request: Request,
    db: Database = Depends(get_db),
) -> ApprovalGate:
    """Approve or block a pending gate from any paired device."""
    device_id = _caller(request, db)
    try:
        return engine.decide_approval(
            db, event_id, payload.decision, device_id=device_id, note=payload.note
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="approval gate not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
