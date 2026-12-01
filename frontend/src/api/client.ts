import type {
  AISettingsStatus,
  AISettingsUpdate,
  AgentGoalRequest,
  AgentRunState,
  AgentRunSummary,
  ApprovalGate,
  CheckpointInfo,
  CheckpointRestoreResult,
  ExplainResponse,
  FeedbackStats,
  FeedbackVerdict,
  GitHubScanRequest,
  GitHubScanResponse,
  GuardianEvent,
  PairingComplete,
  PairingInit,
  PatchApprovalResult,
  PatchProposal,
  ScanReport,
  ScanRequest,
  ScanSummary,
  SyncDevice,
  SyncDeviceKind,
  SyncNowResult,
  SyncPullResponse,
  SyncPushChange,
  SyncPushResponse,
  SyncStatus,
  UnifiedFinding,
  VerifiedFeedback,
} from "../types/contracts";

// In a browser the API is same-origin behind the FastAPI mount; the Tauri webview
// is served from tauri://localhost, so it has to address the engine explicitly.
const BASE =
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window
    ? "http://127.0.0.1:8000/api"
    : "/api";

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

  // -- Online GitHub auditing ----------------------------------------------
  scanGithub: (payload: GitHubScanRequest) =>
    request<GitHubScanResponse>("/scans/github", { method: "POST", body: JSON.stringify(payload) }),

  // -- Vibe-checkpoints ------------------------------------------------------
  listCheckpoints: (workspace?: string) =>
    request<CheckpointInfo[]>(
      workspace ? `/checkpoints?workspace_path=${encodeURIComponent(workspace)}` : "/checkpoints",
    ),

  createCheckpoint: (workspacePath: string, label: string) =>
    request<CheckpointInfo>("/checkpoints", {
      method: "POST",
      body: JSON.stringify({ workspace_path: workspacePath, label }),
    }),

  restoreCheckpoint: (checkpointId: string, workspacePath?: string) =>
    request<CheckpointRestoreResult>(`/checkpoints/${encodeURIComponent(checkpointId)}/restore`, {
      method: "POST",
      body: JSON.stringify({ workspace_path: workspacePath ?? null }),
    }),

  // -- BYOK cloud AI ---------------------------------------------------------
  getAiSettings: () => request<AISettingsStatus>("/settings/ai"),

  updateAiSettings: (payload: AISettingsUpdate) =>
    request<AISettingsStatus>("/settings/ai", { method: "POST", body: JSON.stringify(payload) }),

  explainFinding: (findingId: string) =>
    request<ExplainResponse>(`/findings/${encodeURIComponent(findingId)}/explain`, { method: "POST" }),

  // -- Cross-device sync -----------------------------------------------------
  syncStatus: () => request<SyncStatus>("/sync/status"),

  listDevices: () => request<SyncDevice[]>("/sync/devices"),

  revokeDevice: (deviceId: string) =>
    request<{ revoked: string }>(`/sync/devices/${encodeURIComponent(deviceId)}`, {
      method: "DELETE",
    }),

  startPairing: () => request<PairingInit>("/sync/pair/init", { method: "POST" }),

  completePairing: (code: string, deviceName: string, deviceKind: SyncDeviceKind = "mobile") =>
    request<PairingComplete>("/sync/pair/complete", {
      method: "POST",
      body: JSON.stringify({ code, device_name: deviceName, device_kind: deviceKind }),
    }),

  syncNow: () => request<SyncNowResult>("/sync/now", { method: "POST" }),

  pullChanges: (since: number, limit = 200) =>
    request<SyncPullResponse>(`/sync/pull?since=${since}&limit=${limit}`),

  pushChanges: (changes: SyncPushChange[]) =>
    request<SyncPushResponse>("/sync/push", {
      method: "POST",
      body: JSON.stringify({ changes }),
    }),

  listApprovals: (status: string | null = "pending") =>
    request<ApprovalGate[]>(status ? `/sync/approvals?status=${status}` : "/sync/approvals"),

  decideApproval: (eventId: string, decision: "approve" | "block", note = "") =>
    request<ApprovalGate>(`/sync/approvals/${encodeURIComponent(eventId)}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, note }),
    }),
};

