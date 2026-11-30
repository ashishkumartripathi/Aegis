"""REST surface for scans, findings, AI investigation, patches and exports."""

from __future__ import annotations

import os

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response

from backend.agent.memory import AgentMemory
from backend.agent.orchestrator import AgentOrchestrator
from backend.ai.investigator import investigate
from backend.ai.provider import probe_ollama, resolve_provider
from backend.api.export import render_html, render_json
from backend.pipeline import run_scan, scanner_health
from backend.remediation.manager import ApprovalError, PatchManager
from backend.schemas.contracts import (
    AgentApprovalRequest,
    AgentGoalRequest,
    AgentRejectRequest,
    AgentRunState,
    ApprovalRequest,
    InvestigateRequest,
    PatchApprovalResult,
    PatchProposal,
    ScanReport,
    ScanRequest,
    ScanSummary,
    UnifiedFinding,
)
from backend.storage.database import Database

router = APIRouter(prefix="/api", tags=["codeguard"])


def get_db(request: Request) -> Database:
    return request.app.state.db


# ---------------------------------------------------------------------------
# health
# ---------------------------------------------------------------------------
@router.get("/health")
def health(request: Request, probe_local: bool = Query(default=False)) -> dict:
    """Scanner availability. No network call unless ``probe_local=true``."""
    ollama_status: dict = {"configured": bool(os.environ.get("CODEGUARD_OLLAMA_ENDPOINT"))}
    if probe_local:
        ollama_status["reachable"] = probe_ollama()
    else:
        ollama_status["reachable"] = "not_probed"
    ai_enabled = os.environ.get("CODEGUARD_ALLOW_ONLINE_AI", "0") == "1"
    return {
        "status": "ok",
        "version": request.app.version,
        "scanners": scanner_health(),
        "ollama": ollama_status,
        "ai_investigation_enabled": ai_enabled,
        "offline_default": True,
        "db_path": str(get_db(request).path),
    }


# ---------------------------------------------------------------------------
# scans
# ---------------------------------------------------------------------------
@router.post("/scans", response_model=ScanReport)
def create_scan(payload: ScanRequest, db: Database = Depends(get_db)) -> ScanReport:
    outcome = run_scan(payload, db)
    return outcome.report


@router.get("/scans", response_model=list[ScanSummary])
def list_scans(limit: int = Query(default=50, ge=1, le=500), db: Database = Depends(get_db)) -> list[ScanSummary]:
    return db.list_scans(limit=limit)


@router.get("/scans/{scan_id}", response_model=ScanReport)
def get_scan(scan_id: str, db: Database = Depends(get_db)) -> ScanReport:
    report = db.get_report(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return report


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, db: Database = Depends(get_db)) -> dict:
    report = db.get_report(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="scan not found")
    db.delete_scan(scan_id)
    return {"deleted": scan_id}


@router.get("/scans/{scan_id}/export")
def export_scan(scan_id: str, format: str = Query(default="json"), db: Database = Depends(get_db)) -> Response:
    report = db.get_report(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="scan not found")

    fmt = format.lower().strip()
    if fmt == "json":
        return Response(
            content=render_json(report),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="codeguard-{scan_id[:8]}.json"'},
        )
    if fmt == "html":
        return Response(
            content=render_html(report),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="codeguard-{scan_id[:8]}.html"'},
        )
    raise HTTPException(status_code=400, detail="format must be json or html")


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------
@router.get("/findings/{finding_id}", response_model=UnifiedFinding)
def get_finding(finding_id: str, db: Database = Depends(get_db)) -> UnifiedFinding:
    stored = db.get_finding(finding_id)
    if stored is None:
        raise HTTPException(status_code=404, detail="finding not found")
    return stored["finding"]


@router.post("/findings/{finding_id}/investigate", response_model=UnifiedFinding)
def investigate_finding(
    finding_id: str, payload: InvestigateRequest | None = Body(default=None), db: Database = Depends(get_db)
) -> UnifiedFinding:
    stored = db.get_finding(finding_id)
    if stored is None:
        raise HTTPException(status_code=404, detail="finding not found")

    request_payload = payload or InvestigateRequest()
    decision = resolve_provider(
        offline_only=os.environ.get("CODEGUARD_OFFLINE_ONLY", "0") == "1",
        enable_ai=True,
        external_ai_consent=request_payload.external_ai_consent,
    )
    finding: UnifiedFinding = stored["finding"]
    outcome = investigate(finding, decision)
    updated = finding.model_copy(update={"ai_investigation": outcome.investigation})
    db.update_finding(updated)
    return updated


@router.post("/findings/{finding_id}/propose-patch", response_model=PatchProposal)
def propose_patch(finding_id: str, db: Database = Depends(get_db)) -> PatchProposal:
    stored = db.get_finding(finding_id)
    if stored is None:
        raise HTTPException(status_code=404, detail="finding not found")
    manager = PatchManager(db)
    outcome = manager.propose(stored["finding"], stored["target_path"])
    if outcome.patch is None:
        raise HTTPException(status_code=409, detail=outcome.reason)
    return outcome.patch


# ---------------------------------------------------------------------------
# patches
# ---------------------------------------------------------------------------
@router.get("/patches/{patch_id}")
def get_patch(patch_id: str, db: Database = Depends(get_db)) -> dict:
    row = db.get_patch(patch_id)
    if row is None:
        raise HTTPException(status_code=404, detail="patch not found")
    return {**row, "validation_logs": db.get_validation_logs(patch_id)}


@router.post("/patches/{patch_id}/approve", response_model=PatchApprovalResult)
def approve_patch(
    patch_id: str, payload: ApprovalRequest = Body(...), db: Database = Depends(get_db)
) -> PatchApprovalResult:
    try:
        return PatchManager(db).approve(patch_id, approved=payload.approved)
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/patches/{patch_id}/reject", response_model=PatchProposal)
def reject_patch(patch_id: str, db: Database = Depends(get_db)) -> PatchProposal:
    try:
        return PatchManager(db).reject(patch_id)
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/patches/{patch_id}/validation-logs")
def validation_logs(patch_id: str, db: Database = Depends(get_db)) -> list[dict]:
    if db.get_patch(patch_id) is None:
        raise HTTPException(status_code=404, detail="patch not found")
    return db.get_validation_logs(patch_id)


# ---------------------------------------------------------------------------
# autonomous agent runs (Layer 3)
# ---------------------------------------------------------------------------
@router.post("/agent/runs", response_model=AgentRunState)
def launch_agent_run(payload: AgentGoalRequest, db: Database = Depends(get_db)) -> AgentRunState:
    """Run the 7-phase loop synchronously and persist every step.

    The run stops at ``awaiting_approval``; nothing is written to the repository here.
    """
    return AgentOrchestrator(db, payload).run()


@router.get("/agent/runs")
def list_agent_runs(
    limit: int = Query(default=30, ge=1, le=100), db: Database = Depends(get_db)
) -> list[dict]:
    return AgentMemory(db).summaries(limit)


@router.get("/agent/runs/{run_id}", response_model=AgentRunState)
def get_agent_run(run_id: str, db: Database = Depends(get_db)) -> AgentRunState:
    loaded = AgentMemory(db).load(run_id)
    if loaded is None:
        raise HTTPException(status_code=404, detail="unknown agent run")
    return loaded[0]


@router.post("/agent/runs/{run_id}/approve", response_model=AgentRunState)
def approve_agent_run(
    run_id: str, payload: AgentApprovalRequest, db: Database = Depends(get_db)
) -> AgentRunState:
    loaded = AgentMemory(db).load(run_id)
    if loaded is None:
        raise HTTPException(status_code=404, detail="unknown agent run")
    _state, request = loaded
    try:
        return AgentOrchestrator(db, request).approve(run_id, payload.patch_ids)
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/agent/runs/{run_id}/reject", response_model=AgentRunState)
def reject_agent_run(
    run_id: str, payload: AgentRejectRequest, db: Database = Depends(get_db)
) -> AgentRunState:
    loaded = AgentMemory(db).load(run_id)
    if loaded is None:
        raise HTTPException(status_code=404, detail="unknown agent run")
    _state, request = loaded
    try:
        return AgentOrchestrator(db, request).reject(run_id, payload.patch_ids, payload.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
