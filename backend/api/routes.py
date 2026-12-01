"""REST surface for scans, findings, AI investigation, patches and exports."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response

from backend.agent.memory import AgentMemory
from backend.agent.orchestrator import AgentOrchestrator
from backend.config import get_settings
from backend.ai.investigator import investigate
from backend.ai.provider import probe_ollama, resolve_provider
from backend.api.export import render_html, render_json
from backend.guardian.engine import GuardianEngine
from backend.ingestion.discovery import PathValidationError, validate_target_path
from backend.learning.calibrator import ConfidenceCalibrator
from backend.learning.store import FeedbackStore
from backend.pipeline import run_scan, scanner_health
from backend.remediation.manager import ApprovalError, PatchManager
from backend.schemas.contracts import (
    AISettingsStatus,
    AISettingsUpdate,
    AgentApprovalRequest,
    AgentGoalRequest,
    AgentRejectRequest,
    AgentRunState,
    ApprovalRequest,
    CheckpointInfo,
    CheckpointRequest,
    CheckpointRestoreRequest,
    CheckpointRestoreResult,
    ExplainResponse,
    FeedbackRequest,
    FeedbackStats,
    GitHubScanRequest,
    GitHubScanResponse,
    GuardianEvent,
    GuardianHookRequest,
    GuardianHookResponse,
    InvestigateRequest,
    PatchApprovalResult,
    PatchProposal,
    ScanReport,
    ScanRequest,
    ScanSummary,
    UnifiedFinding,
    VerificationReport,
    VerifiedFeedback,
    VerifyRequest,
)
from backend.storage.database import Database
from backend.verifier.claim_verifier import verify_test_execution
from backend.verifier.symbol_verifier import verify_repository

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


# ---------------------------------------------------------------------------
# verify engine (repository-grounded hallucination detection)
# ---------------------------------------------------------------------------
@router.post("/verify", response_model=VerificationReport)
def verify_target(payload: VerifyRequest, db: Database = Depends(get_db)) -> VerificationReport:
    """Verify every import in a repository against its own AST symbol index."""
    root = validate_target_path(payload.target_path)  # raises -> HTTP 400
    return verify_repository(root)


@router.get("/verify/claims", response_model=VerificationReport)
def verify_claims_for_scan(scan_id: str = Query(...), db: Database = Depends(get_db)) -> VerificationReport:
    """Re-verify the test claims recorded for one scan's patches."""
    report = db.get_report(scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail="scan not found")
    root = validate_target_path(report.target_path)
    verification = verify_repository(root)
    patch_ids = [row["patch_id"] for row in db.list_patches_for_scan(scan_id)]
    verification.claims = verify_test_execution(db, patch_ids)
    return verification


# ---------------------------------------------------------------------------
# improve engine (human-verified feedback)
# ---------------------------------------------------------------------------
@router.post("/feedback", response_model=VerifiedFeedback)
def record_feedback(payload: FeedbackRequest, db: Database = Depends(get_db)) -> VerifiedFeedback:
    """Store one developer verdict. Only human verdicts ever enter the dataset."""
    try:
        return FeedbackStore(db).record(payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/feedback/stats", response_model=FeedbackStats)
def feedback_stats(db: Database = Depends(get_db)) -> FeedbackStats:
    return ConfidenceCalibrator(db).stats()


@router.get("/feedback/export")
def export_feedback(
    limit: int = Query(default=5000, ge=1, le=20000), db: Database = Depends(get_db)
) -> Response:
    """Labelled JSONL for offline training/evaluation."""
    content = ConfidenceCalibrator(db).export_training_jsonl(limit=limit)
    return Response(
        content=content,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="codeguard-verified-feedback.jsonl"',
            "Cache-Control": "no-store",
        },
    )


# ---------------------------------------------------------------------------
# guardian (side-by-side coding-agent checks)
# ---------------------------------------------------------------------------
def _guardian_root(payload: GuardianHookRequest) -> Path:
    candidate = payload.target_path or os.environ.get("CODEGUARD_ROOT") or os.getcwd()
    try:
        return validate_target_path(candidate)
    except PathValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/guardian/events", response_model=GuardianHookResponse)
def record_guardian_event(
    payload: GuardianHookRequest, db: Database = Depends(get_db)
) -> GuardianHookResponse:
    """Evaluate a PreToolUse/PostToolUse payload and persist the decision.

    The decision is returned even when nothing is stored, because a hook must
    never fail open into "no answer" for the calling agent.
    """
    root = _guardian_root(payload)
    engine = GuardianEngine(root=root, db=db)
    response = engine.handle(payload)

    # A `require_approval` decision is a gate, not just a log line: it has to be
    # visible (and decidable) from a paired phone, so it becomes a synced entity.
    event = response.event
    if event is not None and str(event.decision) == "require_approval":
        from backend.sync import engine as sync_engine

        content = None
        for key in ("content", "new_content", "text", "file_text"):
            candidate = (payload.tool_input or {}).get(key)
            if isinstance(candidate, str):
                content = candidate
                break
        sync_engine.register_approval_gate(
            db,
            event_id=event.event_id,
            agent=str(event.agent),
            tool_name=event.tool_name,
            risk_level=str(event.risk_level),
            reason=event.reason,
            session_id=event.session_id,
            target_file=event.target_file,
            diff=sync_engine.build_diff_preview(root, event.target_file, content),
            created_at=event.created_at,
        )

    return response


@router.get("/guardian/events", response_model=list[GuardianEvent])
def list_guardian_events(
    limit: int = Query(default=50, ge=1, le=200), db: Database = Depends(get_db)
) -> list[GuardianEvent]:
    return [GuardianEvent(**row) for row in db.list_guardian_events(limit=limit)]

# ---------------------------------------------------------------------------
# online GitHub auditing
# ---------------------------------------------------------------------------
@router.post("/scans/github", response_model=GitHubScanResponse)
def create_github_scan(
    payload: GitHubScanRequest, db: Database = Depends(get_db)
) -> GitHubScanResponse:
    """Clone a GitHub repository and run the full audit against it."""
    from backend.github import CloneError, OfflineModeError, audit_github_repo
    from backend.github.url import GitHubUrlError

    try:
        result = audit_github_repo(
            payload.repo_url,
            branch=payload.branch,
            github_token=payload.github_token,
            db=db,
            generate_agents_md=payload.generate_agents_md,
        )
    except OfflineModeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except GitHubUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except CloneError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return GitHubScanResponse(
        report=result.report,
        repo_url=result.repo_url,
        branch=result.branch,
        owner=result.owner,
        repo=result.repo,
        agents_md=result.agents_md,
    )


# ---------------------------------------------------------------------------
# vibe-checkpoints
# ---------------------------------------------------------------------------
@router.post("/checkpoints", response_model=CheckpointInfo)
def create_checkpoint_route(payload: CheckpointRequest, db: Database = Depends(get_db)) -> CheckpointInfo:
    from backend.checkpoints import create_checkpoint

    try:
        record = create_checkpoint(db, payload.workspace_path, payload.label)
    except Exception as exc:  # PathValidationError and friends -> 400
        raise HTTPException(status_code=400, detail=f"{type(exc).__name__}: {exc}") from exc
    return CheckpointInfo(**record)


@router.get("/checkpoints", response_model=list[CheckpointInfo])
def list_checkpoints_route(
    workspace_path: str | None = Query(default=None), db: Database = Depends(get_db)
) -> list[CheckpointInfo]:
    from backend.checkpoints import list_checkpoints

    try:
        records = list_checkpoints(db, workspace_path)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"{type(exc).__name__}: {exc}") from exc
    return [CheckpointInfo(**record) for record in records]


@router.post("/checkpoints/{checkpoint_id}/restore", response_model=CheckpointRestoreResult)
def restore_checkpoint_route(
    checkpoint_id: str,
    payload: CheckpointRestoreRequest | None = Body(default=None),
    db: Database = Depends(get_db),
) -> CheckpointRestoreResult:
    from backend.checkpoints import CheckpointError, restore_checkpoint

    record = db.get_checkpoint(checkpoint_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown checkpoint: {checkpoint_id}")
    workspace = (payload.workspace_path if payload else None) or record["workspace_path"]
    try:
        result = restore_checkpoint(db, workspace, checkpoint_id)
    except CheckpointError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"{type(exc).__name__}: {exc}") from exc
    return CheckpointRestoreResult(
        checkpoint_id=result["checkpoint_id"],
        workspace_path=result["workspace_path"],
        restored_files=result["restored_files"],
        files_removed=result["removed_files"],
    )


# ---------------------------------------------------------------------------
# BYOK cloud AI
# ---------------------------------------------------------------------------
def _ai_status(db: Database) -> AISettingsStatus:
    from backend.ai import vault

    stored = db.get_ai_settings()
    if stored is None:
        return AISettingsStatus(configured=False)
    key = None
    try:
        key = vault.load_api_key(stored["provider"])
    except vault.VaultError:
        key = None
    last4 = stored.get("key_last4") or vault.mask_key(key)
    return AISettingsStatus(
        configured=bool(last4) or stored["provider"] == "ollama",
        provider=stored["provider"],
        model=stored["model"],
        last4=last4,
        updated_at=datetime.fromisoformat(stored["updated_at"]),
    )


@router.get("/settings/ai", response_model=AISettingsStatus)
def get_ai_settings(db: Database = Depends(get_db)) -> AISettingsStatus:
    return _ai_status(db)


@router.post("/settings/ai", response_model=AISettingsStatus)
def update_ai_settings(payload: AISettingsUpdate, db: Database = Depends(get_db)) -> AISettingsStatus:
    from backend.ai import byok, vault

    try:
        provider = byok.validate_provider(payload.provider)
    except byok.ProviderCallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    model = (payload.model or byok.default_model(provider)).strip()
    spec = byok.PROVIDER_SPECS[provider]
    last4 = None
    if payload.api_key:
        if not spec.key_required:
            raise HTTPException(status_code=400, detail=f"{spec.label} does not take an API key")
        try:
            last4 = vault.save_api_key(provider, payload.api_key)
        except vault.VaultError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
    else:
        try:
            last4 = vault.mask_key(vault.load_api_key(provider))
        except vault.VaultError:
            last4 = None
        if spec.key_required and not last4:
            raise HTTPException(
                status_code=400, detail=f"{spec.label} requires an api_key on first configuration"
            )

    db.save_ai_settings(provider, model, last4)
    return _ai_status(db)


@router.post("/findings/{finding_id}/explain", response_model=ExplainResponse)
def explain_finding_route(finding_id: str, db: Database = Depends(get_db)) -> ExplainResponse:
    """Ask the user's own provider to explain exactly one finding."""
    from backend.ai import byok, vault

    if get_settings().offline_only:
        raise HTTPException(
            status_code=403,
            detail="Cloud explanations are disabled in offline-only mode. "
            "Set CODEGUARD_OFFLINE_ONLY=false to use your own provider key.",
        )

    stored = db.get_finding(finding_id)
    if stored is None:
        raise HTTPException(status_code=404, detail=f"unknown finding: {finding_id}")
    if db.get_ai_settings() is None:
        raise HTTPException(status_code=400, detail="No AI provider configured. POST /api/settings/ai first.")

    settings_row = db.get_ai_settings() or {}
    provider = settings_row.get("provider") or ""
    model = settings_row.get("model") or byok.default_model(provider)
    try:
        api_key = vault.load_api_key(provider)
    except vault.VaultError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    try:
        explanation = byok.explain_finding(
            stored["finding"], provider=provider, model=model, api_key=api_key
        )
    except byok.ProviderCallError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return ExplainResponse(
        finding_id=finding_id, provider=provider, model=model, explanation=explanation
    )
