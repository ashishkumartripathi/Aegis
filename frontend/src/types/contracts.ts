/**
 * TypeScript mirror of backend/schemas/contracts.py.
 * Keep this file in lockstep with the Pydantic models: the API is the boundary.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type ScannerSource = "bandit" | "gitleaks" | "pip-audit" | "custom-ast";

export type AIStatus = "not_requested" | "completed" | "blocked_offline" | "failed";
export type PatchStatus =
  | "proposed"
  | "approved"
  | "validated"
  | "applied"
  | "rejected"
  | "validation_failed";
export type ScanStatus = "running" | "completed" | "failed";

export interface Evidence {
  file_path: string;
  start_line: number;
  end_line: number;
  code_snippet: string;
  rule_id: string;
  cwe_id: string | null;
}

export interface AIInvestigation {
  status: AIStatus;
  provider: string | null;
  risk_analysis: string | null;
  remediation_guidance: string | null;
  validated_against_evidence: boolean;
}

export interface PatchProposal {
  patch_id: string;
  finding_id: string;
  file_path: string;
  unified_diff: string;
  generator: "libcst-rule" | "ai-assisted";
  status: PatchStatus;
  validation_summary: string | null;
}

export interface UnifiedFinding {
  finding_id: string;
  title: string;
  category: string;
  source: ScannerSource;
  severity: Severity;
  confidence: Confidence;
  description: string;
  why_it_matters: string;
  deterministic_remediation: string;
  evidence: Evidence;
  ai_investigation: AIInvestigation;
  patch_proposal: PatchProposal | null;
}

export interface ScanMetrics {
  duration_seconds: number;
  peak_rss_mb: number;
  files_scanned: number;
  lines_scanned: number;
  ai_requests_made: number;
  scanners_used: string[];
}

export interface ScanRequest {
  target_path: string;
  offline_only: boolean;
  enable_ai: boolean;
  external_ai_consent: boolean;
}

export interface ScanReport {
  scan_id: string;
  target_path: string;
  created_at: string;
  status: ScanStatus;
  metrics: ScanMetrics;
  findings: UnifiedFinding[];
}

export interface ScanSummary {
  scan_id: string;
  target_path: string;
  created_at: string;
  status: string;
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  duration_seconds: number;
  peak_rss_mb: number;
}

export interface ValidationStep {
  stage: string;
  ok: boolean;
  detail: string;
}

export interface PatchApprovalResult {
  patch_id: string;
  status: PatchStatus;
  applied: boolean;
  validation_summary: string;
  steps: ValidationStep[];
}

export interface ScannerHealth {
  available: boolean;
  detail: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  scanners: Record<string, ScannerHealth>;
  ollama: { configured: boolean; reachable: boolean | "not_probed" };
  ai_investigation_enabled: boolean;
  offline_default: boolean;
  db_path: string;
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_STYLES: Record<
  Severity,
  { badge: string; dot: string; bar: string; label: string }
> = {
  critical: {
    badge:
      "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/40",
    dot: "bg-[#DC2626]",
    bar: "#DC2626",
    label: "Critical",
  },
  high: {
    badge:
      "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
    dot: "bg-[#F58220]",
    bar: "#F58220",
    label: "High",
  },
  medium: {
    badge:
      "bg-amber-50 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40",
    dot: "bg-[#F59E0B]",
    bar: "#F59E0B",
    label: "Medium",
  },
  low: {
    badge:
      "bg-sky-50 text-sky-700 border-sky-300 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/40",
    dot: "bg-[#2B95D6]",
    bar: "#2B95D6",
    label: "Low",
  },
  info: {
    badge:
      "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-500/15 dark:text-slate-300 dark:border-slate-500/40",
    dot: "bg-slate-500",
    bar: "#64748B",
    label: "Info",
  },
};
