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
    unresolved_finding_ids: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class AgentApprovalRequest(BaseModel):
    patch_ids: list[str] = Field(min_length=1)


class AgentRejectRequest(BaseModel):
    patch_ids: list[str] = Field(default_factory=list)
    reason: str = ""


__all__ = [
    "AIInvestigation",
    "AgentApprovalRequest",
    "AgentGoalRequest",
    "AgentRejectRequest",
    "AgentRunState",
    "AgentStepTrace",
    "ApprovalRequest",
    "Confidence",
    "Evidence",
    "ExploitabilityAssessment",
    "InvestigateRequest",
    "InvestigationTask",
    "PatchApprovalResult",
    "PatchProposal",
    "ScanMetrics",
    "ScanReport",
    "ScanRequest",
    "ScanSummary",
    "ScannerSource",
    "Severity",
    "UnifiedFinding",
]
