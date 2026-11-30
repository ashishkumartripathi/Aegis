import type {
  AgentGoalRequest,
  AgentRunState,
  AgentRunSummary,
  FeedbackStats,
  FeedbackVerdict,
  GuardianEvent,
  PatchApprovalResult,
  PatchProposal,
  ScanReport,
  ScanRequest,
  ScanSummary,
  UnifiedFinding,
  VerifiedFeedback,
} from "../types/contracts";

const BASE = "/api";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${BASE}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      detail = typeof body?.detail === "string" ? body.detail : JSON.stringify(body?.detail ?? body);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(detail, response.status);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export const api = {
  createScan: (payload: ScanRequest) =>
    request<ScanReport>("/scans", { method: "POST", body: JSON.stringify(payload) }),

  listScans: (limit = 25) => request<ScanSummary[]>(`/scans?limit=${limit}`),

  getScan: (scanId: string) => request<ScanReport>(`/scans/${encodeURIComponent(scanId)}`),

  deleteScan: (scanId: string) =>
    request<{ deleted: string }>(`/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" }),

  investigate: (findingId: string, externalConsent = false) =>
    request<UnifiedFinding>(`/findings/${encodeURIComponent(findingId)}/investigate`, {
      method: "POST",
      body: JSON.stringify({ external_ai_consent: externalConsent }),
    }),

  proposePatch: (findingId: string) =>
    request<PatchProposal>(`/findings/${encodeURIComponent(findingId)}/propose-patch`, { method: "POST" }),

  approvePatch: (patchId: string) =>
    request<PatchApprovalResult>(`/patches/${encodeURIComponent(patchId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ approved: true }),
    }),

  rejectPatch: (patchId: string) =>
    request<PatchProposal>(`/patches/${encodeURIComponent(patchId)}/reject`, { method: "POST" }),

  launchAgent: (payload: AgentGoalRequest) =>
    request<AgentRunState>("/agent/runs", { method: "POST", body: JSON.stringify(payload) }),

  listAgentRuns: (limit = 20) => request<AgentRunSummary[]>(`/agent/runs?limit=${limit}`),

  getAgentRun: (runId: string) => request<AgentRunState>(`/agent/runs/${encodeURIComponent(runId)}`),

  approveAgentRun: (runId: string, patchIds: string[]) =>
    request<AgentRunState>(`/agent/runs/${encodeURIComponent(runId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ patch_ids: patchIds }),
    }),

  rejectAgentRun: (runId: string, patchIds: string[], reason: string) =>
    request<AgentRunState>(`/agent/runs/${encodeURIComponent(runId)}/reject`, {
      method: "POST",
      body: JSON.stringify({ patch_ids: patchIds, reason }),
    }),

  exportUrl: (scanId: string, format: "json" | "html") =>
    `${BASE}/scans/${encodeURIComponent(scanId)}/export?format=${format}`,

  // -- Improve engine: verified feedback ------------------------------------
  submitFeedback: (findingId: string, verdict: FeedbackVerdict, developerNote = "") =>
    request<VerifiedFeedback>("/feedback", {
      method: "POST",
      body: JSON.stringify({
        finding_id: findingId,
        verdict,
        developer_note: developerNote,
      }),
    }),

  feedbackStats: () => request<FeedbackStats>("/feedback/stats"),

  feedbackExportUrl: () => `${BASE}/feedback/export`,

  // -- Guardian: live coding-agent decisions --------------------------------
  listGuardianEvents: (limit = 30) => request<GuardianEvent[]>(`/guardian/events?limit=${limit}`),
};
