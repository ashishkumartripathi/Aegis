import { useState } from "react";
import { Bot, Loader2, Play, ShieldCheck, Sparkles, Terminal } from "lucide-react";
import MetricsHeader from "../components/MetricsHeader";
import SourceBar from "../components/SourceBar";
import SeverityCharts from "../components/SeverityCharts";
import FindingsTable from "../components/FindingsTable";
import type { Theme } from "../theme/palette";
import type {
  AgentGoalRequest,
  AgentRunState,
  ExploitabilityAssessment,
  GitHubScanRequest,
  ScanReport,
  UnifiedFinding,
} from "../types/contracts";

export const DEFAULT_GOAL =
  "Investigate my entire repository. Find critical vulnerabilities, determine their exploitability, " +
  "prioritize risks, propose fixes, and verify those fixes after my approval.";

interface Props {
  report: ScanReport | null;
  run: AgentRunState | null;
  theme: Theme;
  busy: boolean;
  progress: string | null;
  error: string | null;
  onLaunchAgent: (payload: AgentGoalRequest) => Promise<void>;
  onQuickScan: (path: string) => Promise<void>;
  onGithubScan: (payload: GitHubScanRequest) => Promise<void>;
  agentsMd: string | null;
  githubMeta: { repo_url: string; branch: string } | null;
  onDismissAgentsMd: () => void;
  onSelectFinding: (finding: UnifiedFinding) => void;
  selectedId: string | null;
}

function healthTone(score: number) {
  if (score >= 90) return "text-emerald-600 dark:text-emerald-400";
  if (score >= 70) return "text-sky";
  if (score >= 50) return "text-[#F59E0B]";
  return "text-[#DC2626]";
}

export default function SecurityDashboard({
  report,
  run,
  theme,
  busy,
  progress,
  error,
  onLaunchAgent,
  onQuickScan,
  onGithubScan,
  agentsMd,
  githubMeta,
  onDismissAgentsMd,
  onSelectFinding,
  selectedId,
}: Props) {
  const [path, setPath] = useState("");
  const [goal, setGoal] = useState(DEFAULT_GOAL);
  const [offlineOnly, setOfflineOnly] = useState(true);
  const [enableAi, setEnableAi] = useState(false);

  const assessments: Record<string, ExploitabilityAssessment> = Object.fromEntries(
    (run?.assessments ?? []).map((assessment) => [assessment.finding_id, assessment]),
  );
  const exploitable = (run?.assessments ?? []).filter(
    (a) => a.verdict === "exploitable" || a.verdict === "likely_exploitable",
  ).length;

  const disabled = busy || !path.trim();

  return (
    <div className="space-y-4">
      <SourceBar
        busy={busy}
        onLocalScan={onQuickScan}
        onGithubScan={onGithubScan}
        agentsMd={agentsMd}
        githubMeta={githubMeta}
        onDismissAgentsMd={onDismissAgentsMd}
      />

      <section className="card animate-fade-up p-5">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
              <Bot className="h-4 w-4 text-flame" /> Autonomous security engineer
            </h2>
            <p className="text-[11px] text-muted">
              Goal-driven loop: understand → plan → investigate → reason → remediate → approval → verify
            </p>
          </div>
          <span className="pill-navy">
            <ShieldCheck className="h-3 w-3" /> Deterministic authority
          </span>
        </div>

        <label htmlFor="goal" className="label mb-2 block">
          Goal
        </label>
        <textarea
          id="goal"
          className="input mb-4 min-h-[64px] resize-y text-[13px] leading-relaxed"
          value={goal}
          onChange={(event) => setGoal(event.target.value)}
          spellCheck={false}
        />

        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <div className="flex-1">
            <label htmlFor="target" className="label mb-2 block">
              Repository path
            </label>
            <div className="relative">
              <Terminal className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted" />
              <input
                id="target"
                className="input pl-9"
                placeholder="/home/you/projects/my-service"
                value={path}
                onChange={(event) => setPath(event.target.value)}
                spellCheck={false}
                autoComplete="off"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setOfflineOnly((value) => !value)}
              aria-pressed={offlineOnly}
              className={`badge px-3 py-1.5 transition ${
                offlineOnly
                  ? "border-info-border bg-info-tint text-info-fg"
                  : "border-line bg-slate-100 text-slate-600 dark:bg-slate-500/10 dark:text-slate-300"
              }`}
              title="Offline mode makes zero network calls."
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {offlineOnly ? "Offline only" : "Network allowed"}
            </button>

            <button
              type="button"
              onClick={() => setEnableAi((value) => !value)}
              aria-pressed={enableAi}
              disabled={offlineOnly}
              className={`badge px-3 py-1.5 transition disabled:cursor-not-allowed disabled:opacity-45 ${
                enableAi && !offlineOnly
                  ? "border-warn-border bg-warn-tint text-warn-fg"
                  : "border-line bg-slate-50 text-slate-500 dark:bg-slate-500/10 dark:text-slate-400"
              }`}
              title={offlineOnly ? "AI is blocked while offline-only is on" : "Add optional AI reasoning"}
            >
              <Sparkles className="h-3.5 w-3.5" />
              AI investigation
            </button>

            <button
              type="button"
              className="btn-warn"
              disabled={disabled}
              onClick={() =>
                onLaunchAgent({
                  target_path: path.trim(),
                  goal: goal.trim() || DEFAULT_GOAL,
                  offline_only: offlineOnly,
                  enable_ai: enableAi && !offlineOnly,
                  external_ai_consent: false,
                  max_steps: 12,
                })
              }
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              {busy ? "Agent working" : "Launch agent"}
            </button>

            <button
              type="button"
              className="btn-ghost"
              disabled={disabled}
              onClick={() => onQuickScan(path.trim())}
              title="Run the deterministic scanners only, with no agent loop"
            >
              Quick scan
            </button>
          </div>
        </div>

        {progress && (
          <p className="mt-3 font-mono text-xs text-info-fg" role="status">
            {progress}
          </p>
        )}
      </section>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-red-300 bg-red-50 p-3 text-sm text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300"
        >
          {error}
        </div>
      )}

      {run && (
        <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="card border-l-[3px] border-l-navy p-4">
            <p className="label">Repository health</p>
            <p className={`mt-2 font-mono text-2xl font-bold ${healthTone(run.current_health_score)}`}>
              {run.current_health_score}
              <span className="text-sm font-normal text-muted">/100</span>
            </p>
            <p className="mt-1 text-[11px] text-muted">
              started at {run.initial_health_score}
              {run.current_health_score !== run.initial_health_score && (
                <span className="ml-1 font-semibold text-emerald-600 dark:text-emerald-400">
                  +{run.current_health_score - run.initial_health_score}
                </span>
              )}
            </p>
          </div>
          <div className="card border-l-[3px] border-l-flame p-4">
            <p className="label">Exploitable critical / high</p>
            <p className="mt-2 font-mono text-2xl font-bold text-[#F58220]">{exploitable}</p>
            <p className="mt-1 text-[11px] text-muted">{run.assessments.length} findings assessed</p>
          </div>
          <div className="card border-l-[3px] border-l-sky p-4">
            <p className="label">Agent steps</p>
            <p className="mt-2 font-mono text-2xl font-bold text-sky">{run.steps.length}</p>
            <p className="mt-1 text-[11px] text-muted">{run.plan.length} planned tasks</p>
          </div>
          <div className="card border-l-[3px] border-l-emerald-500 p-4">
            <p className="label">Verified fixes</p>
            <p className="mt-2 font-mono text-2xl font-bold text-emerald-600 dark:text-emerald-400">
              {run.verified_patch_ids.length}
            </p>
            <p className="mt-1 text-[11px] text-muted">
              {run.proposed_patches.filter((p) => p.status === "proposed").length} awaiting approval
            </p>
          </div>
        </section>
      )}

      {!report ? (
        <div className="card p-10 text-center">
          <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
            <Terminal className="h-6 w-6 text-accent" />
          </div>
          <h2 className="font-display text-base font-bold tracking-[-0.02em] text-heading">Point CodeGuard at a local repository</h2>
          <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-muted">
            Launch the agent to scan, reason about exploitability and propose verified fixes — or run the
            deterministic scanners alone. Nothing leaves your machine in offline mode.
          </p>
          <pre className="mx-auto mt-4 w-fit rounded-lg border border-line bg-code-bg px-4 py-2 text-left font-mono text-[11px] text-body">
            codeguard scan ./my-service --fail-on high
          </pre>
        </div>
      ) : (
        <>
          <MetricsHeader report={report} />
          <SeverityCharts report={report} theme={theme} />
          <FindingsTable
            findings={report.findings}
            assessments={assessments}
            onSelect={onSelectFinding}
            selectedId={selectedId}
          />
        </>
      )}
    </div>
  );
}
