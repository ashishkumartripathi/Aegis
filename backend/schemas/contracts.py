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


__all__ = [
    "AIInvestigation",
    "ApprovalRequest",
    "Confidence",
    "Evidence",
    "InvestigateRequest",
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
