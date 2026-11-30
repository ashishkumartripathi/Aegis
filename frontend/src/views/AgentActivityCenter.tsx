import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  Circle,
  Clock,
  Copy,
  Loader2,
  ShieldAlert,
  Radio,
  Wrench,
  XCircle,
} from "lucide-react";
import GuardianStream from "../components/GuardianStream";
import type { AgentRunState, AgentStepTrace } from "../types/contracts";
import { PHASE_LABELS } from "../types/contracts";

interface Props {
  run: AgentRunState | null;
  onOpenRemediation: () => void;
}

const PRIORITY_STYLE: Record<string, string> = {
  critical: "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/40",
  high: "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
  medium:
    "bg-amber-50 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40",
  low: "bg-sky-50 text-sky-700 border-sky-300 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/40",
};

function TaskStatusIcon({ status }: { status: string }) {
  if (status === "completed") return <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />;
  if (status === "in_progress") return <Loader2 className="h-4 w-4 animate-spin text-sky" />;
  if (status === "skipped") return <Circle className="h-4 w-4 text-muted" />;
  return <Circle className="h-4 w-4 text-muted" />;
}

function StepStatusChip({ step }: { step: AgentStepTrace }) {
  const map: Record<string, string> = {
    completed: "bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-500/10 dark:text-emerald-300 dark:border-emerald-500/40",
    running: "bg-sky-50 text-sky-700 border-sky-300 dark:bg-sky-500/10 dark:text-sky-300 dark:border-sky-500/40",
    awaiting_approval:
      "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/10 dark:text-orange-300 dark:border-orange-500/40",
    blocked: "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-500/10 dark:text-slate-300 dark:border-slate-500/40",
    failed: "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/10 dark:text-red-300 dark:border-red-500/40",
  };
  return <span className={`badge ${map[step.status] ?? map.blocked}`}>{step.status.replace("_", " ")}</span>;
}

function EvidenceChip({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard is optional */
    }
  };
  const looksLikeLocation = /^[\w./\\-]+:\d+/.test(value);
  return (
    <button
      type="button"
      onClick={copy}
      title={looksLikeLocation ? "Copy file:line reference" : "Copy evidence"}
      className={`inline-flex max-w-full items-center gap-1 rounded border px-1.5 py-0.5 text-left font-mono text-[11px] transition ${
        looksLikeLocation
          ? "border-info-border bg-info-tint text-info-fg hover:bg-info-tint/70"
          : "border-line bg-slate-50 text-body hover:bg-row-hover dark:bg-slate-500/10 dark:text-slate-300"
      }`}
    >
      {copied ? <Check className="h-2.5 w-2.5 shrink-0" /> : <Copy className="h-2.5 w-2.5 shrink-0 opacity-60" />}
      <span className="truncate">{value}</span>
    </button>
  );
}

function StepCard({ step, onOpenRemediation }: { step: AgentStepTrace; onOpenRemediation: () => void }) {
  return (
    <article className="card animate-fade-up p-4">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="grid h-7 w-7 place-items-center rounded-lg bg-accent-soft font-mono text-[11px] font-bold text-accent">
            {String(step.step_number).padStart(2, "0")}
          </span>
          <span className="text-[11px] font-bold uppercase tracking-[0.12em] text-heading">
            {PHASE_LABELS[step.phase]}
          </span>
          <StepStatusChip step={step} />
        </div>
        <span className="flex items-center gap-1 font-mono text-[11px] text-muted">
          <Clock className="h-3 w-3" />
          {new Date(step.timestamp).toLocaleTimeString()}
        </span>
      </header>

      <ol className="mt-3 space-y-2.5">
        <li>
          <p className="label mb-0.5">1 · What the agent did</p>
          <p className="text-sm font-semibold leading-snug text-body">{step.current_action}</p>
        </li>

        <li>
          <p className="label mb-0.5">2 · Tool selected &amp; why</p>
          <div className="flex flex-wrap items-start gap-2">
            <span className="badge border-line bg-slate-50 font-mono normal-case text-heading dark:bg-slate-500/10">
              {step.tool_selected ?? "no tool"}
            </span>
            <p className="min-w-0 flex-1 text-xs leading-relaxed text-body">{step.tool_rationale}</p>
          </div>
        </li>

        <li>
          <p className="label mb-1">3 · Evidence discovered</p>
          {step.evidence_discovered.length === 0 ? (
            <p className="text-xs italic text-muted">No new evidence in this step.</p>
          ) : (
            <div className="flex flex-wrap gap-1">
              {step.evidence_discovered.map((item, index) => (
                <EvidenceChip key={`${step.step_id}-${index}`} value={item} />
              ))}
            </div>
          )}
        </li>

        <li>
          <p className="label mb-0.5">4 · Next planned action</p>
          <p className="flex items-start gap-1.5 text-xs leading-relaxed text-body">
            <ArrowRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky" />
            {step.next_planned_action}
          </p>
        </li>

        <li>
          <p className="label mb-1">5 · Permission</p>
          {step.requires_permission ? (
            <div className="rounded-lg border border-[#FDBA74] bg-[#FFF7ED] p-2.5 dark:border-orange-500/40 dark:bg-orange-500/10">
              <p className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wide text-[#C2410C] dark:text-orange-300">
                <ShieldAlert className="h-3.5 w-3.5" /> Human authorization required
              </p>
              <p className="mt-1 text-xs leading-relaxed text-[#7C2D12] dark:text-orange-200">
                {step.permission_reason ?? "This step needs your explicit approval."}
              </p>
              <button type="button" className="btn-warn mt-2" onClick={onOpenRemediation}>
                <Wrench className="h-4 w-4" /> Review in Remediation Center
              </button>
            </div>
          ) : (
            <p className="flex items-center gap-1.5 text-xs text-muted">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              No permission needed — read-only tool.
            </p>
          )}
        </li>
      </ol>
    </article>
  );
}

export default function AgentActivityCenter({ run, onOpenRemediation }: Props) {
  const [showGuardian, setShowGuardian] = useState(false);
  const guardianToggle = (
    <button
      type="button"
      className={showGuardian ? "btn-primary" : "btn-ghost"}
      onClick={() => setShowGuardian((value) => !value)}
      aria-pressed={showGuardian}
      title="Watch external coding agents (Antigravity, Claude Code) in real time"
    >
      <Radio className="h-4 w-4" />
      {showGuardian ? "Hide guardian stream" : "Live guardian stream"}
    </button>
  );

  if (!run) {
    return (
      <div className="space-y-4">
        <div className="card p-10 text-center">
          <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
            <Bot className="h-6 w-6 text-accent" />
          </div>
          <h2 className="font-display text-base font-bold tracking-[-0.02em] text-heading">No agent run yet</h2>
          <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-muted">
            Launch the agent from the Security Dashboard. Every decision it makes — tool choice, evidence,
            next action and permission requests — will be recorded here.
          </p>
          <div className="mt-3 flex justify-center">{guardianToggle}</div>
        </div>
        {showGuardian && <GuardianStream />}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {showGuardian && <GuardianStream />}

      <div className="grid gap-4 lg:grid-cols-[330px_minmax(0,1fr)]">
      <aside className="space-y-3">
        <section className="card p-4">
          <header className="mb-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Investigation plan</h2>
            <span className="badge border-line bg-slate-50 text-muted dark:bg-slate-500/10">
              {run.plan.filter((t) => t.status === "completed").length}/{run.plan.length}
            </span>
          </header>
          <ul className="space-y-2">
            {run.plan.map((task) => (
              <li key={task.task_id} className="rounded-lg border border-line bg-surface-alt p-2.5">
                <div className="flex items-start gap-2">
                  <span className="mt-0.5">
                    <TaskStatusIcon status={task.status} />
                  </span>
                  <div className="min-w-0">
                    <p className="text-xs font-semibold leading-snug text-body">{task.title}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      <span className={`badge ${PRIORITY_STYLE[task.priority]}`}>{task.priority}</span>
                      <span className="font-mono text-[11px] uppercase text-muted">{task.status}</span>
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-muted">{task.rationale}</p>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="card p-4">
          <h2 className="mb-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">Run facts</h2>
          <dl className="space-y-1.5 text-[11px]">
            <div className="flex justify-between gap-2">
              <dt className="text-muted">Status</dt>
              <dd className="font-semibold uppercase text-body">{run.status.replace("_", " ")}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted">Health</dt>
              <dd className="font-mono text-body">
                {run.initial_health_score} → {run.current_health_score}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted">Steps</dt>
              <dd className="font-mono text-body">{run.steps.length}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted">Patches</dt>
              <dd className="font-mono text-body">{run.proposed_patches.length}</dd>
            </div>
          </dl>
          <p className="mt-2 border-t border-line pt-2 font-mono text-[11px] text-muted">{run.run_id.slice(0, 8)}</p>
        </section>
      </aside>

      <section className="space-y-3">
        <header className="card flex flex-wrap items-center justify-between gap-2 p-4">
          <div>
            <h2 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Step-by-step decision feed</h2>
            <p className="text-[11px] text-muted">
              Every step answers: what happened, which tool, what evidence, what next, and does it need you.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {guardianToggle}
            {run.proposed_patches.some((p) => p.status === "proposed") && (
              <button type="button" className="btn-ghost" onClick={onOpenRemediation}>
                <Wrench className="h-4 w-4" /> Open remediation
              </button>
            )}
          </div>
        </header>

        {run.steps.map((step) => (
          <StepCard key={step.step_id} step={step} onOpenRemediation={onOpenRemediation} />
        ))}

        {run.status === "failed" && (
          <div className="rounded-xl border border-red-300 bg-red-50 p-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300">
            <p className="flex items-center gap-1.5 font-bold">
              <AlertTriangle className="h-3.5 w-3.5" /> Run halted
            </p>
            <p className="mt-1">
              The step budget was exhausted before the plan finished. Increase <code>max_steps</code> to
              continue.
            </p>
          </div>
        )}

        {run.status === "awaiting_approval" && (
          <div className="rounded-xl border border-[#FDBA74] bg-[#FFF7ED] p-3 dark:border-orange-500/40 dark:bg-orange-500/10">
            <p className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wide text-[#C2410C] dark:text-orange-300">
              <XCircle className="h-3.5 w-3.5" /> Paused at the approval gate
            </p>
            <p className="mt-1 text-xs text-[#7C2D12] dark:text-orange-200">
              {run.proposed_patches.length} patch proposal(s) are waiting. Nothing has been written to your
              repository.
            </p>
            <button type="button" className="btn-warn mt-2" onClick={onOpenRemediation}>
              <Wrench className="h-4 w-4" /> Go to Remediation Center
            </button>
          </div>
        )}
      </section>
      </div>
    </div>
  );
}
