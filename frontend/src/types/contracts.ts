/**
 * TypeScript mirror of backend/schemas/contracts.py.
 * Keep this file in lockstep with the Pydantic models: the API is the boundary.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type ScannerSource = "bandit" | "gitleaks" | "pip-audit" | "custom-ast" | "symbol-verifier";
export type Pillar = "protect" | "verify";
export type FeedbackVerdict =
  | "confirmed_vulnerability"
  | "confirmed_hallucination"
  | "false_positive"
  | "accepted_risk";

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
  /** protect = security weakness, verify = repository-grounded correctness defect. */
  pillar: Pillar;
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


// ---------------------------------------------------------------------------
// Layer 3: autonomous agent runtime (mirrors backend AgentRunState et al.)
// ---------------------------------------------------------------------------
export type AgentStatus = "running" | "awaiting_approval" | "verifying" | "completed" | "failed";
export type AgentPhase =
  | "understand"
  | "plan"
  | "investigate"
  | "reason"
  | "remediate"
  | "await_approval"
  | "verify";
export type Verdict = "exploitable" | "likely_exploitable" | "uncertain" | "unlikely_false_positive";

export interface AgentGoalRequest {
  target_path: string;
  goal: string;
  offline_only: boolean;
  enable_ai: boolean;
  external_ai_consent: boolean;
  max_steps: number;
}

export interface InvestigationTask {
  task_id: string;
  title: string;
  priority: "critical" | "high" | "medium" | "low";
  status: "pending" | "in_progress" | "completed" | "skipped";
  target_finding_id: string | null;
  rationale: string;
}

export interface ExploitabilityAssessment {
  finding_id: string;
  verdict: Verdict;
  priority_score: number;
  attack_path_summary: string;
  taint_sources: string[];
  call_chain: string[];
  evidence_refs: string[];
}

export interface AgentStepTrace {
  step_id: string;
  run_id: string;
  step_number: number;
  phase: AgentPhase;
  current_action: string;
  tool_selected: string | null;
  tool_rationale: string;
  evidence_discovered: string[];
  next_planned_action: string;
  requires_permission: boolean;
  permission_reason: string | null;
  status: "running" | "completed" | "awaiting_approval" | "blocked" | "failed";
  timestamp: string;
}

export interface AgentRunState {
  run_id: string;
  target_path: string;
  goal: string;
  status: AgentStatus;
  initial_health_score: number;
  current_health_score: number;
  scan_id: string | null;
  plan: InvestigationTask[];
  steps: AgentStepTrace[];
  assessments: ExploitabilityAssessment[];
  proposed_patches: PatchProposal[];
  verified_patch_ids: string[];
  rejected_patch_ids: string[];
  unresolved_finding_ids: string[];
  /** Full detail for every still-open finding, so the report can explain each risk. */
  unresolved_findings: UnifiedFinding[];
  post_scan_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgentRunSummary {
  run_id: string;
  target_path: string;
  goal: string;
  status: AgentStatus;
  initial_health_score: number;
  current_health_score: number;
  created_at: string;
  updated_at: string;
  step_count: number;
  patch_count: number;
  pending_approvals: number;
  verified_fixes: number;
  unresolved: number;
}

export const VERDICT_STYLES: Record<Verdict, { label: string; badge: string; dot: string }> = {
  exploitable: {
    label: "Exploitable",
    badge: "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/40",
    dot: "bg-[#DC2626]",
  },
  likely_exploitable: {
    label: "Likely exploitable",
    badge:
      "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
    dot: "bg-[#F58220]",
  },
  uncertain: {
    label: "Uncertain",
    badge:
      "bg-amber-50 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40",
    dot: "bg-[#F59E0B]",
  },
  unlikely_false_positive: {
    label: "Unlikely",
    badge:
      "bg-sky-50 text-sky-700 border-sky-300 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/40",
    dot: "bg-[#2B95D6]",
  },
};

export const PHASE_LABELS: Record<AgentPhase, string> = {
  understand: "Understand",
  plan: "Plan",
  investigate: "Investigate",
  reason: "Reason",
  remediate: "Remediate",
  await_approval: "Approval gate",
  verify: "Verify",
};


// ---------------------------------------------------------------------------
// Verify + Improve + Guardian (mirrors the Stage 12 Pydantic models)
// ---------------------------------------------------------------------------
export interface VerifiedFeedback {
  feedback_id: string;
  finding_id: string;
  fingerprint: string;
  pillar: Pillar;
  category: string;
  rule_id: string;
  features: Record<string, unknown>;
  verdict: FeedbackVerdict;
  developer_note: string;
  created_at: string;
}

export interface FeedbackStats {
  total: number;
  confirmed_vulnerability: number;
  confirmed_hallucination: number;
  false_positive: number;
  accepted_risk: number;
  protect: number;
  verify: number;
  distinct_fingerprints: number;
  last_recorded_at: string | null;
}

export interface ClaimVerification {
  claim: string;
  kind: "test_file" | "test_execution" | "file_reference";
  status: "verified" | "missing" | "unverified";
  detail: string;
  evidence_ref: string | null;
}

export interface VerificationReport {
  root: string;
  files_verified: number;
  duration_ms: number;
  findings: UnifiedFinding[];
  claims: ClaimVerification[];
}

export type GuardianDecisionValue = "allow" | "warn" | "require_approval" | "block";
export type GuardianRisk = "none" | "low" | "medium" | "high" | "critical";

export interface GuardianDecision {
  decision: GuardianDecisionValue;
  risk_level: GuardianRisk;
  reason: string;
  evidence: string[];
  checks: Record<string, string>;
  latency_ms: number;
  target_file: string | null;
}

export interface GuardianEvent {
  event_id: string;
  session_id: string | null;
  agent: string;
  hook: string;
  tool_name: string;
  target_file: string | null;
  decision: GuardianDecisionValue;
  risk_level: GuardianRisk;
  reason: string;
  evidence: string[];
  findings_count: number;
  latency_ms: number;
  created_at: string;
}

export interface GuardianHookResponse {
  decision: GuardianDecision;
  event: GuardianEvent | null;
  findings_summary: string[];
}

export const PILLAR_STYLES: Record<Pillar, { label: string; badge: string; dot: string }> = {
  protect: {
    label: "Protect",
    badge: "bg-sky-50 text-sky-700 border-sky-300 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/40",
    dot: "bg-[#2B95D6]",
  },
  verify: {
    label: "Verify",
    badge:
      "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
    dot: "bg-[#F58220]",
  },
};

export const GUARDIAN_STYLES: Record<
  GuardianDecisionValue,
  { label: string; badge: string; dot: string }
> = {
  allow: {
    label: "Allowed",
    badge:
      "bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/40",
    dot: "bg-emerald-500",
  },
  warn: {
    label: "Warned",
    badge: "bg-amber-50 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40",
    dot: "bg-[#F59E0B]",
  },
  require_approval: {
    label: "Approval gate",
    badge:
      "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
    dot: "bg-[#F58220]",
  },
  block: {
    label: "Blocked",
    badge: "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/40",
    dot: "bg-[#DC2626]",
  },
};

export const FEEDBACK_OPTIONS: { verdict: FeedbackVerdict; label: string; hint: string }[] = [
  { verdict: "confirmed_vulnerability", label: "Confirm issue", hint: "This is a real, exploitable problem" },
  {
    verdict: "confirmed_hallucination",
    label: "Confirm hallucination",
    hint: "The referenced symbol/API does not exist",
  },
  { verdict: "false_positive", label: "False positive", hint: "The pattern is safe in this context" },
];

// ---------------------------------------------------------------------------
// Hybrid workflows (Task 2A backend surface)
// ---------------------------------------------------------------------------
export interface GitHubScanRequest {
  repo_url: string;
  branch?: string;
  github_token?: string | null;
  generate_agents_md?: boolean;
}

export interface GitHubScanResponse {
  report: ScanReport;
  repo_url: string;
  branch: string;
  owner: string;
  repo: string;
  agents_md: string | null;
}

export interface CheckpointInfo {
  checkpoint_id: string;
  workspace_path: string;
  label: string;
  file_count: number;
  total_bytes: number;
  created_at: string;
}

export interface CheckpointRestoreResult {
  checkpoint_id: string;
  workspace_path: string;
  restored_files: number;
  files_removed: number;
}

export interface AISettingsStatus {
  configured: boolean;
  provider: string | null;
  model: string | null;
  last4: string | null;
  updated_at: string | null;
  available_providers: string[];
}

export interface AISettingsUpdate {
  provider: string;
  model?: string | null;
  api_key?: string | null;
}

export interface ExplainResponse {
  finding_id: string;
  provider: string;
  model: string;
  explanation: string;
}

export const AI_PROVIDERS: { id: string; label: string; hint: string; needsKey: boolean; model: string }[] = [
  { id: "gemini", label: "Google Gemini", hint: "generativelanguage.googleapis.com", needsKey: true, model: "gemini-2.0-flash" },
  { id: "openai", label: "OpenAI", hint: "api.openai.com", needsKey: true, model: "gpt-4o-mini" },
  { id: "anthropic", label: "Anthropic", hint: "api.anthropic.com", needsKey: true, model: "claude-3-5-sonnet-latest" },
  { id: "openrouter", label: "OpenRouter", hint: "openrouter.ai", needsKey: true, model: "openai/gpt-4o-mini" },
  { id: "ollama", label: "Ollama (local)", hint: "localhost:11434", needsKey: false, model: "llama3.2" },
];

/* ------------------------------------------------------------------ sync */

export type SyncDeviceKind = "desktop" | "mobile" | "web";

export interface SyncDevice {
  device_id: string;
  name: string;
  kind: SyncDeviceKind;
  platform: string;
  status: "active" | "revoked";
  paired_at: string;
  last_seen_at: string | null;
  pull_cursor: number;
}

export interface PairingInit {
  code: string;
  qr_payload: string;
  expires_at: string;
  workspace_fingerprint: string;
  server_url: string;
}

export interface PairingComplete {
  device: SyncDevice;
  sync_token: string;
  workspace_secret: string;
  cursor: number;
}

export interface SyncStatus {
  paired_devices: number;
  pending_approvals: number;
  cursor: number;
  queued_changes: number;
  offline_only: boolean;
  workspace_fingerprint: string;
  last_sync_at: string | null;
}

export interface ApprovalGate {
  event_id: string;
  session_id: string | null;
  agent: string;
  tool_name: string;
  target_file: string | null;
  risk_level: string;
  reason: string;
  diff: string;
  status: "pending" | "approved" | "blocked";
  decided_by: string | null;
  decided_at: string | null;
  note: string;
  created_at: string;
}

export interface SyncNowResult {
  offline: boolean;
  queued: number;
  sent: number;
  cursor: number;
  synced_at?: string;
}

export interface SyncChange {
  seq: number;
  entity: string;
  entity_id: string;
  op: "upsert" | "delete";
  payload: string;
  origin_device: string;
  entity_updated_at: string;
}

export interface SyncPullResponse {
  changes: SyncChange[];
  cursor: number;
  offline: boolean;
}

export interface SyncPushChange {
  entity: string;
  entity_id: string;
  op?: "upsert" | "delete";
  payload: string;
  entity_updated_at: string;
  origin_device?: string | null;
}

export interface SyncPushResponse {
  applied: number;
  rejected: number;
  conflicts: string[];
  cursor: number;
  offline: boolean;
}
