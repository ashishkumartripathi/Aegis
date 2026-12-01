import { useCallback, useEffect, useState } from "react";
import { Bot, Download, FileJson, Moon, Settings2, ShieldCheck, Smartphone, Sun } from "lucide-react";
import { ApiError, api } from "./api/client";
import AiSettingsModal from "./components/AiSettingsModal";
import DevicesPanel from "./components/DevicesPanel";
import FindingDetailModal from "./components/FindingDetailModal";
import MobileGuardian from "./views/MobileGuardian";
import { useIsMobile } from "./lib/useIsMobile";
import ScanHistory from "./components/ScanHistory";
import ViewSwitcher, { type ViewKey } from "./components/ViewSwitcher";
import AgentActivityCenter from "./views/AgentActivityCenter";
import RemediationCenter from "./views/RemediationCenter";
import SecurityDashboard from "./views/SecurityDashboard";
import SecurityReport from "./views/SecurityReport";
import { THEME_STORAGE_KEY, type Theme } from "./theme/palette";
import type {
  AgentGoalRequest,
  AgentRunState,
  AgentRunSummary,
  ScanReport,
  ScanSummary,
  GitHubScanRequest,
  UnifiedFinding,
} from "./types/contracts";

/** Light (Blue–White–Orange) is the default; the toggle stays functional. */
function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = localStorage.getItem(THEME_STORAGE_KEY);
    return stored === "dark" ? "dark" : "light";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  }, [theme]);

  return [theme, () => setTheme((current) => (current === "dark" ? "light" : "dark"))];
}

const AGENT_STATUS_STYLE: Record<string, string> = {
  awaiting_approval: "border-[#FDBA74] bg-[#FFF7ED] text-[#C2410C]",
  completed: "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300",
  failed: "border-red-300 bg-red-50 text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300",
  running: "border-info-border bg-info-tint text-info-fg",
  verifying: "border-info-border bg-info-tint text-info-fg",
};

export default function App() {
  const [theme, toggleTheme] = useTheme();
  const [view, setView] = useState<ViewKey>("dashboard");
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [agentRuns, setAgentRuns] = useState<AgentRunSummary[]>([]);
  const [agentRun, setAgentRun] = useState<AgentRunState | null>(null);
  const [selected, setSelected] = useState<UnifiedFinding | null>(null);
  const [agentsMd, setAgentsMd] = useState<string | null>(null);
  const [githubMeta, setGithubMeta] = useState<{ repo_url: string; branch: string } | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [devicesOpen, setDevicesOpen] = useState(false);
  const isMobile = useIsMobile();
  // The tray's "Run Quick Scan" lands the user on the dashboard.
  useEffect(() => {
    if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) return;
    let unlisten: (() => void) | undefined;
    void (async () => {
      try {
        const { listen } = await import("@tauri-apps/api/event");
        unlisten = await listen("codeguard:quick-scan", () => setView("dashboard"));
      } catch {
        /* not running inside the desktop shell */
      }
    })();
    return () => unlisten?.();
  }, []);

  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshHistory = useCallback(async () => {
    try {
      const [scanRows, runRows] = await Promise.all([api.listScans(30), api.listAgentRuns(20)]);
      setScans(scanRows);
      setAgentRuns(runRows);
    } catch {
      /* history is optional chrome; the primary action is the run itself */
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
  }, [refreshHistory]);

  const loadScan = async (scanId: string | null | undefined) => {
    if (!scanId) return;
    try {
      setReport(await api.getScan(scanId));
    } catch {
      /* the report may have been deleted; the agent state is still valid */
    }
  };

  const githubScan = async (payload: GitHubScanRequest) => {
    setBusy(true);
    setError(null);
    setAgentsMd(null);
    setGithubMeta(null);
    try {
      const result = await api.scanGithub(payload);
      setReport(result.report);
      setSelected(null);
      setAgentsMd(result.agents_md ?? null);
      setGithubMeta({ repo_url: result.repo_url, branch: result.branch });
      setProgress(
        `Audited ${result.owner}/${result.repo}@${result.branch} · ${result.report.findings.length} findings`,
      );
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Repository audit failed");
      setProgress(null);
    } finally {
      setBusy(false);
    }
  };

  const launchAgent = async (payload: AgentGoalRequest) => {
    setBusy(true);
    setError(null);
    setSelected(null);
    setProgress("Agent is scanning, planning and reasoning (offline, deterministic)…");
    try {
      const run = await api.launchAgent(payload);
      setAgentRun(run);
      await loadScan(run.scan_id);
      setView("agent");
      setProgress(
        `Run ${run.run_id.slice(0, 8)} · ${run.status.replace("_", " ")} · ` +
          `${run.plan.length} tasks · health ${run.initial_health_score}/100`,
      );
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Agent run failed");
      setProgress(null);
    } finally {
      setBusy(false);
    }
  };

  const quickScan = async (path: string) => {
    setBusy(true);
    setError(null);
    setSelected(null);
    setProgress("Running deterministic scanners offline (no network, no AI)…");
    try {
      const result = await api.createScan({
        target_path: path,
        offline_only: true,
        enable_ai: false,
        external_ai_consent: false,
      });
      setReport(result);
      setProgress(
        `Completed in ${result.metrics.duration_seconds.toFixed(2)}s · ${result.findings.length} findings`,
      );
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Scan failed");
      setProgress(null);
    } finally {
      setBusy(false);
    }
  };

  const openScan = async (scanId: string) => {
    setBusy(true);
    setError(null);
    try {
      const loaded = await api.getScan(scanId);
      setReport(loaded);
      setSelected(null);
      setView("dashboard");
      setProgress(`Loaded scan ${scanId.slice(0, 8)} from SQLite`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not load scan");
    } finally {
      setBusy(false);
    }
  };

  const openAgentRun = async (runId: string) => {
    setBusy(true);
    setError(null);
    try {
      const run = await api.getAgentRun(runId);
      setAgentRun(run);
      await loadScan(run.scan_id);
      setSelected(null);
      setView("agent");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not load agent run");
    } finally {
      setBusy(false);
    }
  };

  const deleteScan = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
      if (report?.scan_id === scanId) {
        setReport(null);
        setSelected(null);
      }
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not delete scan");
    }
  };

  const approvePatches = async (patchIds: string[]) => {
    if (!agentRun) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.approveAgentRun(agentRun.run_id, patchIds);
      setAgentRun(updated);
      // Show the repository as it is *now*: the post-patch re-scan, not the baseline.
      await loadScan(updated.post_scan_id ?? updated.scan_id);
      setProgress(
        `Verified ${updated.verified_patch_ids.length} patch(es) · health ${updated.initial_health_score} → ${updated.current_health_score}`,
      );
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Patch approval failed");
    } finally {
      setBusy(false);
    }
  };

  const rejectPatches = async (patchIds: string[], reason: string) => {
    if (!agentRun) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.rejectAgentRun(agentRun.run_id, patchIds, reason);
      setAgentRun(updated);
      setProgress(`Rejected ${patchIds.length} patch(es); repository left untouched`);
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Rejection failed");
    } finally {
      setBusy(false);
    }
  };

  const updateFinding = (updated: UnifiedFinding) => {
    setSelected(updated);
    setReport((current) => {
      if (!current) return current;
      return {
        ...current,
        findings: current.findings.map((finding) =>
          finding.finding_id === updated.finding_id ? updated : finding,
        ),
      };
    });
  };

  const pendingApprovals = agentRun?.proposed_patches.filter((p) => p.status === "proposed").length ?? 0;

  // A phone (or ?remote=1 on a desktop) gets the touch-first companion shell:
  // the four-pane console needs a keyboard and a wide viewport to be usable.
  if (isMobile) {
    return (
      <>
        <MobileGuardian onOpenDevices={() => setDevicesOpen(true)} />
        {devicesOpen && <DevicesPanel onClose={() => setDevicesOpen(false)} />}
      </>
    );
  }

  return (
    <div className="app-canvas text-body">
      <div className="h-[3px] w-full bg-top-accent" />

      <header className="sticky top-0 z-20 border-b border-line bg-surface">
        <div className="mx-auto max-w-[1440px] px-4 py-3 lg:px-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="relative grid h-10 w-10 place-items-center rounded-xl bg-navy shadow-pill ring-1 ring-inset ring-white/10">
                <ShieldCheck className="h-5 w-5 text-white" strokeWidth={2.2} />
                <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-flame ring-2 ring-surface" />
              </div>
              <div>
                <h1 className="font-display text-xl font-bold tracking-[-0.02em] text-heading">
                  CodeGuard<span className="text-flame"> AI</span>
                </h1>
                <p className="text-[11px] font-medium uppercase tracking-[0.16em] text-muted">
                  Autonomous AI security engineer
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="pill-navy">
                <span className="h-1.5 w-1.5 rounded-full bg-info" />
                Layer 3 · agent runtime
              </span>
              {report && (
                <>
                  <a className="btn-ghost" href={api.exportUrl(report.scan_id, "json")} download>
                    <FileJson className="h-4 w-4 text-accent" /> JSON
                  </a>
                  <a className="btn-ghost" href={api.exportUrl(report.scan_id, "html")} download>
                    <Download className="h-4 w-4 text-accent" /> HTML
                  </a>
                </>
              )}
              <button
                type="button"
                className="btn-ghost px-2 py-2"
                onClick={() => setDevicesOpen(true)}
                aria-label="Devices and sync"
                title="Pair a phone, revoke a device, sync now"
              >
                <Smartphone className="h-4 w-4" />
              </button>
              <button
                type="button"
                className="btn-ghost px-2 py-2"
                onClick={() => setSettingsOpen(true)}
                aria-label="AI and mode settings"
                title="AI provider, key and offline mode"
              >
                <Settings2 className="h-4 w-4" />
              </button>
              <button
                type="button"
                className="btn-ghost px-2 py-2"
                onClick={toggleTheme}
                aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              >
                {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <div className="mt-3">
            <ViewSwitcher
              view={view}
              onChange={setView}
              stepCount={agentRun?.steps.length ?? 0}
              pendingApprovals={pendingApprovals}
              agentStatus={agentRun?.status ?? null}
            />
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] px-4 py-6 lg:px-8">
        {error && (
          <div
            role="alert"
            className="mb-4 rounded-xl border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300"
          >
            {error}
          </div>
        )}

        {view === "dashboard" && (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
            <SecurityDashboard
              report={report}
              run={agentRun}
              theme={theme}
              busy={busy}
              progress={progress}
              error={null}
              onLaunchAgent={launchAgent}
              onQuickScan={quickScan}
              onGithubScan={githubScan}
              agentsMd={agentsMd}
              githubMeta={githubMeta}
              onDismissAgentsMd={() => {
                setAgentsMd(null);
                setGithubMeta(null);
              }}
              onSelectFinding={setSelected}
              selectedId={selected?.finding_id ?? null}
            />

            <aside className="space-y-4">
              <ScanHistory
                scans={scans}
                activeScanId={report?.scan_id ?? null}
                busy={busy}
                onOpen={openScan}
                onRefresh={refreshHistory}
                onDelete={deleteScan}
              />

              <section className="card p-4">
                <header className="mb-3 flex items-center justify-between">
                  <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
                    <Bot className="h-4 w-4 text-flame" /> Agent runs
                  </h3>
                  <span className="badge border-line bg-slate-50 text-muted dark:bg-slate-500/10">
                    {agentRuns.length}
                  </span>
                </header>
                {agentRuns.length === 0 ? (
                  <p className="py-4 text-center text-xs text-muted">No agent runs stored yet.</p>
                ) : (
                  <ul className="max-h-[300px] space-y-1.5 overflow-y-auto pr-1">
                    {agentRuns.map((run) => (
                      <li key={run.run_id}>
                        <button
                          type="button"
                          onClick={() => void openAgentRun(run.run_id)}
                          className={`w-full rounded-lg border p-2.5 text-left transition hover:bg-row-hover ${
                            agentRun?.run_id === run.run_id
                              ? "border-info-border bg-info-tint"
                              : "border-line bg-surface"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[11px] font-bold uppercase text-heading">
                              {run.run_id.slice(0, 8)}
                            </span>
                            <span
                              className={`badge ${AGENT_STATUS_STYLE[run.status] ?? AGENT_STATUS_STYLE.running}`}
                            >
                              {run.status.replace("_", " ")}
                            </span>
                          </div>
                          <p className="mt-1 line-clamp-2 text-[11px] leading-snug text-body">{run.goal}</p>
                          <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                            <span className="font-mono">
                              health {run.initial_health_score} → {run.current_health_score}
                            </span>
                            <span>·</span>
                            <span>{run.step_count} steps</span>
                            {run.pending_approvals > 0 && (
                              <span className="rounded border border-[#FDBA74] bg-[#FFF7ED] px-1 font-bold text-[#C2410C]">
                                {run.pending_approvals} pending
                              </span>
                            )}
                          </p>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="card p-4">
                <h3 className="label mb-2">Governance</h3>
                <ul className="space-y-2 text-[11px] leading-relaxed text-body">
                  <li className="border-l-2 border-navy pl-2">
                    Deterministic scanners decide what is vulnerable; AI is optional and offline by default.
                  </li>
                  <li className="border-l-2 border-sky pl-2">
                    Every step is recorded: action, tool, rationale, evidence, next action, permission.
                  </li>
                  <li className="border-l-2 border-flame pl-2">
                    No write happens until you approve a specific patch id in the Remediation Center.
                  </li>
                </ul>
              </section>
            </aside>
          </div>
        )}

        {view === "agent" && (
          <AgentActivityCenter run={agentRun} onOpenRemediation={() => setView("remediation")} />
        )}

        {view === "remediation" && (
          <RemediationCenter
            run={agentRun}
            busy={busy}
            onApprove={approvePatches}
            onReject={rejectPatches}
          />
        )}

        {view === "report" && <SecurityReport run={agentRun} report={report} />}
      </main>

      <AiSettingsModal open={settingsOpen} onClose={() => setSettingsOpen(false)} />

      {devicesOpen && <DevicesPanel onClose={() => setDevicesOpen(false)} />}

      {selected && (
        <FindingDetailModal
          finding={selected}
          onClose={() => setSelected(null)}
          onFindingChange={updateFinding}
        />
      )}
    </div>
  );
}
