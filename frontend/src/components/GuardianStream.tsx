import { useCallback, useEffect, useState } from "react";
import { Activity, Ban, BellRing, CheckCircle2, Clock, RefreshCw, ShieldAlert, Terminal } from "lucide-react";
import { api } from "../api/client";
import { GUARDIAN_STYLES } from "../types/contracts";
import type { GuardianDecisionValue, GuardianEvent } from "../types/contracts";

const DECISION_ICON: Record<GuardianDecisionValue, typeof CheckCircle2> = {
  allow: CheckCircle2,
  warn: ShieldAlert,
  require_approval: BellRing,
  block: Ban,
};

const POLL_MS = 5000;

const EXAMPLE_PAYLOAD = '{"tool_name":"run_command","tool_input":{"CommandLine":"rm -rf /"}}';
const EXAMPLE_COMMAND = `echo '${EXAMPLE_PAYLOAD}' \\\n  | codeguard hook pre-tool --agent antigravity --root .`;

/** Live PreToolUse / PostToolUse decisions from external coding agents. */
export default function GuardianStream({ refreshKey = 0 }: { refreshKey?: number }) {
  const [events, setEvents] = useState<GuardianEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setEvents(await api.listGuardianEvents(30));
      setError(null);
    } catch {
      setError("Could not read guardian events from SQLite.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, load]);

  const counts = events.reduce<Record<string, number>>((acc, event) => {
    acc[event.decision] = (acc[event.decision] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <section className="card animate-fade-up overflow-hidden">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line p-4">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-bold text-heading">
            <Activity className="h-4 w-4 text-flame" /> Live guardian stream
          </h2>
          <p className="text-[11px] text-muted">
            Antigravity · Claude Code · Codex — every PreToolUse / PostToolUse decision, straight from SQLite.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {(["allow", "warn", "require_approval", "block"] as const).map((key) => (
            <span
              key={key}
              className={`badge ${GUARDIAN_STYLES[key].badge} ${counts[key] ? "" : "opacity-45"}`}
              title={`${counts[key] ?? 0} ${GUARDIAN_STYLES[key].label} decision(s)`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${GUARDIAN_STYLES[key].dot}`} />
              {GUARDIAN_STYLES[key].label} {counts[key] ?? 0}
            </span>
          ))}
          <button
            type="button"
            className="btn-ghost px-2 py-1"
            onClick={() => setAutoRefresh((value) => !value)}
            aria-pressed={autoRefresh}
            title={autoRefresh ? "Pause live refresh" : "Resume live refresh"}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading && autoRefresh ? "animate-spin" : ""}`} />
            {autoRefresh ? "Live" : "Paused"}
          </button>
        </div>
      </header>

      {error && (
        <p className="border-b border-line bg-[#FFF7ED] px-4 py-2 text-[11px] font-medium text-[#C2410C] dark:bg-orange-500/10 dark:text-orange-300">
          {error}
        </p>
      )}

      {events.length === 0 ? (
        <div className="p-6 text-center">
          <p className="text-xs font-semibold text-heading">No hook events recorded yet</p>
          <p className="mx-auto mt-1 max-w-md text-[11px] leading-relaxed text-muted">
            Install a template from <span className="mono">integrations/</span> and the next tool call from your
            coding agent appears here within seconds. Each row is one auditable decision — nothing is written to
            your repository by CodeGuard.
          </p>
          <pre className="mx-auto mt-3 w-fit rounded-lg border border-line bg-code-bg px-3 py-2 text-left font-mono text-[10px] text-body">
            {EXAMPLE_COMMAND}
          </pre>
        </div>
      ) : (
        <ul className="max-h-[340px] divide-y divide-[color:var(--line)] overflow-y-auto">
          {events.map((event) => {
            const Icon = DECISION_ICON[event.decision];
            const style = GUARDIAN_STYLES[event.decision];
            return (
              <li key={event.event_id} className="flex items-start gap-3 bg-surface px-4 py-2.5">
                <span className={`mt-0.5 badge ${style.badge}`}>
                  <Icon className="h-3 w-3" />
                  {style.label}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-1.5 text-[11px] font-semibold text-heading">
                    <Terminal className="h-3 w-3 text-muted" />
                    <span className="font-mono">{event.tool_name}</span>
                    <span className="text-muted">·</span>
                    <span className="font-mono text-info-fg">{event.agent}</span>
                    <span className="text-muted">·</span>
                    <span className="uppercase tracking-wide text-muted">
                      {event.hook.replace("_", "-")}
                    </span>
                    {event.target_file && (
                      <span className="font-mono text-[10px] text-body">{event.target_file}</span>
                    )}
                  </p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-body">{event.reason}</p>
                  {event.evidence.length > 0 && (
                    <p className="mt-0.5 line-clamp-1 font-mono text-[10px] text-muted">
                      {event.evidence[0]}
                    </p>
                  )}
                </div>
                <div className="shrink-0 text-right">
                  <p className="flex items-center justify-end gap-1 font-mono text-[10px] text-muted">
                    <Clock className="h-3 w-3" />
                    {new Date(event.created_at).toLocaleTimeString()}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] uppercase text-muted">{event.risk_level}</p>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
