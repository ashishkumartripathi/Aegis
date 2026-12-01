"""Canonical data contracts shared by the engine, API, CLI and dashboard.

This module is the single source of truth for every payload that crosses a
process boundary. ``frontend/src/types/contracts.ts`` mirrors these models.
"""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ScannerSource(str, Enum):
    BANDIT = "bandit"
    GITLEAKS = "gitleaks"
    PIP_AUDIT = "pip-audit"
    CUSTOM_AST = "custom-ast"
    SYMBOL_VERIFIER = "symbol-verifier"


# ``protect`` findings are security weaknesses; ``verify`` findings are
# repository-grounded correctness problems (invented symbols, unprovable claims).
Pillar = Literal["protect", "verify"]
FeedbackVerdict = Literal[
    "confirmed_vulnerability", "confirmed_hallucination", "false_positive", "accepted_risk"
]
GuardianAgent = Literal["antigravity", "claude-code", "codex"]
GuardianHook = Literal["pre_tool", "post_tool"]
GuardianDecisionValue = Literal["allow", "warn", "require_approval", "block"]
GuardianRisk = Literal["none", "low", "medium", "high", "critical"]


class Evidence(BaseModel):
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    code_snippet: str
    rule_id: str
    cwe_id: str | None = None


class AIInvestigation(BaseModel):
    status: Literal["not_requested", "completed", "blocked_offline", "failed"] = "not_requested"
    provider: str | None = None
    risk_analysis: str | None = None
    remediation_guidance: str | None = None
    validated_against_evidence: bool = False


class PatchProposal(BaseModel):
    patch_id: str
    finding_id: str
    file_path: str
    unified_diff: str
    generator: Literal["libcst-rule", "ai-assisted"]
    status: Literal[
        "proposed", "approved", "validated", "applied", "rejected", "validation_failed"
    ] = "proposed"
    validation_summary: str | None = None


class UnifiedFinding(BaseModel):
    finding_id: str
    title: str
    category: str
    source: ScannerSource
    severity: Severity
    confidence: Confidence
    description: str
    why_it_matters: str
    deterministic_remediation: str
    evidence: Evidence
    ai_investigation: AIInvestigation = Field(default_factory=AIInvestigation)
    patch_proposal: PatchProposal | None = None
    # Defaults to "protect" so every finding persisted before the Verify engine
    # existed keeps parsing unchanged.
    pillar: Pillar = "protect"


class ScanMetrics(BaseModel):
    duration_seconds: float
    peak_rss_mb: float
    files_scanned: int
    lines_scanned: int
    ai_requests_made: int = 0
    scanners_used: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    target_path: str
    offline_only: bool = True
    enable_ai: bool = False
    external_ai_consent: bool = False


class ScanReport(BaseModel):
    scan_id: str
    target_path: str
    created_at: datetime
    status: Literal["running", "completed", "failed"]
    metrics: ScanMetrics
    findings: list[UnifiedFinding]
    # Provenance: a local folder audit or a cloned GitHub repository.
    source_type: Literal["local", "github"] = "local"
    repo_url: str | None = None


class ScanSummary(BaseModel):
    """Lightweight row used by the history views (not part of the scan contract)."""

    scan_id: str
    target_path: str
    created_at: datetime
    status: str
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    duration_seconds: float
    peak_rss_mb: float


class ApprovalRequest(BaseModel):
    approved: bool = Field(
        default=False,
        description="Must be explicitly true. A patch is never applied by accident.",
    )


class PatchApprovalResult(BaseModel):
    patch_id: str
    status: str
    applied: bool
    validation_summary: str
    steps: list[dict] = Field(default_factory=list)


class InvestigateRequest(BaseModel):
    external_ai_consent: bool = False


# ---------------------------------------------------------------------------
# Layer 3: autonomous agent runtime
# ---------------------------------------------------------------------------
class AgentGoalRequest(BaseModel):
    """A goal for the autonomous agent. Offline and AI-off by default."""

    target_path: str
    goal: str
    offline_only: bool = True
    enable_ai: bool = False
    external_ai_consent: bool = False
    max_steps: int = Field(default=12, ge=1, le=40)


class InvestigationTask(BaseModel):
    task_id: str
    title: str
    priority: Literal["critical", "high", "medium", "low"]
    status: Literal["pending", "in_progress", "completed", "skipped"] = "pending"
    target_finding_id: str | None = None
    rationale: str


class ExploitabilityAssessment(BaseModel):
    finding_id: str
    verdict: Literal["exploitable", "likely_exploitable", "uncertain", "unlikely_false_positive"]
    priority_score: int = Field(ge=1, le=100)
    attack_path_summary: str
    taint_sources: list[str] = Field(default_factory=list)
    call_chain: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class AgentStepTrace(BaseModel):
    """One auditable decision. Answers the five developer observability questions."""

    step_id: str
    run_id: str
    step_number: int = Field(ge=1)
    phase: Literal["understand", "plan", "investigate", "reason", "remediate", "await_approval", "verify"]
    current_action: str
    tool_selected: str | None = None
    tool_rationale: str
    evidence_discovered: list[str] = Field(default_factory=list)
    next_planned_action: str
    requires_permission: bool = False
    permission_reason: str | None = None
    status: Literal["running", "completed", "awaiting_approval", "blocked", "failed"]
    timestamp: datetime


class AgentRunState(BaseModel):
    run_id: str
    target_path: str
    goal: str
    status: Literal["running", "awaiting_approval", "verifying", "completed", "failed"]
    initial_health_score: int = Field(ge=0, le=100)
    current_health_score: int = Field(ge=0, le=100)
    scan_id: str | None = None
    plan: list[InvestigationTask] = Field(default_factory=list)
    steps: list[AgentStepTrace] = Field(default_factory=list)
    assessments: list[ExploitabilityAssessment] = Field(default_factory=list)
    proposed_patches: list[PatchProposal] = Field(default_factory=list)
    verified_patch_ids: list[str] = Field(default_factory=list)
    rejected_patch_ids: list[str] = Field(default_factory=list)
    # Every finding that is still open at the end of the run: unpatched findings
    # from the post-patch re-scan plus anything a human rejected. The ids belong
    # to the latest scan, and ``unresolved_findings`` carries the detail so the
    # report never needs a second lookup to explain an accepted risk.
    unresolved_finding_ids: list[str] = Field(default_factory=list)
    unresolved_findings: list[UnifiedFinding] = Field(default_factory=list)
    # Id of the scan taken *after* patching, so the audit can show current state.
    post_scan_id: str | None = None
    created_at: datetime
    updated_at: datetime


class AgentApprovalRequest(BaseModel):
    patch_ids: list[str] = Field(min_length=1)


class AgentRejectRequest(BaseModel):
    patch_ids: list[str] = Field(default_factory=list)
    reason: str = ""


# ---------------------------------------------------------------------------
# Verify engine: repository-grounded hallucination detection
# ---------------------------------------------------------------------------
class ClaimVerification(BaseModel):
    """A single verifiable statement checked against the repository/database."""

    claim: str
    kind: Literal["test_file", "test_execution", "file_reference"]
    status: Literal["verified", "missing", "unverified"]
    detail: str
    evidence_ref: str | None = None


class VerificationReport(BaseModel):
    root: str
    files_verified: int
    duration_ms: float
    findings: list[UnifiedFinding] = Field(default_factory=list)
    claims: list[ClaimVerification] = Field(default_factory=list)


class VerifyRequest(BaseModel):
    target_path: str


# ---------------------------------------------------------------------------
# Improve engine: human-verified continuous learning
# ---------------------------------------------------------------------------
class VerifiedFeedback(BaseModel):
    feedback_id: str
    finding_id: str
    # rule_id + category + normalized signature: the unit of generalization.
    fingerprint: str
    pillar: Pillar = "protect"
    category: str
    rule_id: str
    features: dict = Field(default_factory=dict)
    verdict: FeedbackVerdict
    developer_note: str = ""
    created_at: datetime


class FeedbackRequest(BaseModel):
    finding_id: str
    verdict: FeedbackVerdict
    developer_note: str = ""
    # Optional overrides for feedback on findings that are not in SQLite yet.
    pillar: Pillar | None = None
    category: str | None = None
    rule_id: str | None = None
    features: dict = Field(default_factory=dict)


class FeedbackStats(BaseModel):
    total: int = 0
    confirmed_vulnerability: int = 0
    confirmed_hallucination: int = 0
    false_positive: int = 0
    accepted_risk: int = 0
    protect: int = 0
    verify: int = 0
    distinct_fingerprints: int = 0
    last_recorded_at: datetime | None = None


class CalibrationResult(BaseModel):
    finding_id: str
    fingerprint: str
    original_confidence: Confidence
    calibrated_confidence: Confidence
    sample_size: int = 0
    reason: str


# ---------------------------------------------------------------------------
# Guardian: side-by-side checks for external coding agents
# ---------------------------------------------------------------------------
class GuardianHookRequest(BaseModel):
    agent: GuardianAgent = "antigravity"
    hook: GuardianHook = "pre_tool"
    tool_name: str
    tool_input: dict = Field(default_factory=dict)
    # Repository the agent is editing. Defaults to the CODEGUARD_ROOT env var/process cwd.
    target_path: str | None = None
    session_id: str | None = None


class GuardianDecision(BaseModel):
    decision: GuardianDecisionValue
    risk_level: GuardianRisk
    reason: str
    evidence: list[str] = Field(default_factory=list)
    checks: dict[str, str] = Field(default_factory=dict)
    latency_ms: float = 0.0
    target_file: str | None = None


class GuardianEvent(BaseModel):
    event_id: str
    session_id: str | None = None
    agent: str
    hook: str
    tool_name: str
    target_file: str | None = None
    decision: str
    risk_level: str
    reason: str
    evidence: list[str] = Field(default_factory=list)
    findings_count: int = 0
    # How long the hook took. Shown in the live stream so a slow post-tool scan
    # is visible instead of silently stalling the agent.
    latency_ms: float = 0.0
    created_at: datetime


class GuardianHookResponse(BaseModel):
    decision: GuardianDecision
    event: GuardianEvent | None = None
    findings_summary: list[str] = Field(default_factory=list)


# -- Cross-device sync -------------------------------------------------------


class SyncDevice(BaseModel):
    """A paired phone / laptop / browser that may read the journal."""

    device_id: str
    name: str
    kind: Literal["desktop", "mobile", "web"] = "desktop"
    platform: str = ""
    status: Literal["active", "revoked"] = "active"
    paired_at: datetime
    last_seen_at: datetime | None = None
    pull_cursor: int = 0


class PairingInitResponse(BaseModel):
    """Everything the workstation shows as a QR code or a six-digit code."""

    code: str
    qr_payload: str
    expires_at: datetime
    workspace_fingerprint: str
    server_url: str


class PairingCompleteRequest(BaseModel):
    code: str
    device_name: str = "Mobile device"
    device_kind: Literal["desktop", "mobile", "web"] = "mobile"
    platform: str = ""


class PairingCompleteResponse(BaseModel):
    device: SyncDevice
    #: Bearer token for this device. Sent once; only its hash is stored.
    sync_token: str
    #: Workspace key, so a device that typed the code can decrypt the journal.
    workspace_secret: str
    cursor: int


class SyncChange(BaseModel):
    """One journal row. ``payload`` is a Fernet token, never plaintext."""

    seq: int
    entity: str
    entity_id: str
    op: Literal["upsert", "delete"] = "upsert"
    payload: str
    origin_device: str
    entity_updated_at: datetime


class SyncPushChange(BaseModel):
    entity: str
    entity_id: str
    op: Literal["upsert", "delete"] = "upsert"
    payload: str
    entity_updated_at: datetime
    origin_device: str | None = None


class SyncPushRequest(BaseModel):
    changes: list[SyncPushChange] = Field(default_factory=list)


class SyncPushResponse(BaseModel):
    applied: int = 0
    rejected: int = 0
    conflicts: list[str] = Field(default_factory=list)
    cursor: int = 0
    offline: bool = False


class SyncPullResponse(BaseModel):
    changes: list[SyncChange] = Field(default_factory=list)
    cursor: int = 0
    offline: bool = False


class ApprovalGate(BaseModel):
    """A guardian ``require_approval`` decision waiting for a human."""

    event_id: str
    session_id: str | None = None
    agent: str
    tool_name: str
    target_file: str | None = None
    risk_level: str
    reason: str
    diff: str = ""
    status: Literal["pending", "approved", "blocked"] = "pending"
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str = ""
    created_at: datetime


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "block"]
    note: str = ""


class SyncStatus(BaseModel):
    paired_devices: int = 0
    pending_approvals: int = 0
    cursor: int = 0
    queued_changes: int = 0
    offline_only: bool = True
    workspace_fingerprint: str = ""
    last_sync_at: datetime | None = None


__all__ = [
    "AIInvestigation",
    "AgentApprovalRequest",
    "AgentGoalRequest",
    "AgentRejectRequest",
    "AgentRunState",
    "AgentStepTrace",
    "ApprovalDecisionRequest",
    "ApprovalGate",
    "ApprovalRequest",
    "CalibrationResult",
    "ClaimVerification",
    "Confidence",
    "Evidence",
    "ExploitabilityAssessment",
    "FeedbackRequest",
    "FeedbackStats",
    "FeedbackVerdict",
    "GuardianAgent",
    "GuardianDecision",
    "GuardianDecisionValue",
    "GuardianEvent",
    "GuardianHook",
    "GuardianHookRequest",
    "GuardianHookResponse",
    "GuardianRisk",
    "InvestigateRequest",
    "InvestigationTask",
    "PairingCompleteRequest",
    "PairingCompleteResponse",
    "PairingInitResponse",
    "PatchApprovalResult",
    "PatchProposal",
    "Pillar",
    "ScanMetrics",
    "ScanReport",
    "ScanRequest",
    "ScanSummary",
    "ScannerSource",
    "Severity",
    "SyncChange",
    "SyncDevice",
    "SyncPullResponse",
    "SyncPushChange",
    "SyncPushRequest",
    "SyncPushResponse",
    "SyncStatus",
    "UnifiedFinding",
    "VerificationReport",
    "VerifiedFeedback",
    "VerifyRequest",
]

# ---------------------------------------------------------------------------
# Online GitHub auditing, vibe-checkpoints and BYOK settings
# ---------------------------------------------------------------------------


class GitHubScanRequest(BaseModel):
    repo_url: str
    branch: str = "main"
    github_token: str | None = None
    generate_agents_md: bool = True


class GitHubScanResponse(BaseModel):
    report: ScanReport
    repo_url: str
    branch: str
    owner: str
    repo: str
    agents_md: str | None = None


class CheckpointRequest(BaseModel):
    workspace_path: str
    label: str = ""


class CheckpointInfo(BaseModel):
    checkpoint_id: str
    workspace_path: str
    label: str = ""
    file_count: int = 0
    total_bytes: int = 0
    created_at: datetime


class CheckpointRestoreRequest(BaseModel):
    workspace_path: str | None = None


class CheckpointRestoreResult(BaseModel):
    checkpoint_id: str
    workspace_path: str
    restored_files: int
    files_removed: int


class AISettingsStatus(BaseModel):
    """Never carries the key: only whether one exists and its last four characters."""

    configured: bool = False
    provider: str | None = None
    model: str | None = None
    last4: str | None = None
    updated_at: datetime | None = None
    available_providers: list[str] = Field(
        default_factory=lambda: ["anthropic", "gemini", "ollama", "openai", "openrouter"]
    )


class AISettingsUpdate(BaseModel):
    provider: str
    model: str | None = None
    api_key: str | None = None


class ExplainResponse(BaseModel):
    finding_id: str
    provider: str
    model: str
    explanation: str
