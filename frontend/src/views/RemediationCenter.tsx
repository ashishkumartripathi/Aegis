import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  CircleSlash,
  GitBranch,
  Loader2,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import DiffViewer from "../components/DiffViewer";
import ExploitabilityBadge from "../components/ExploitabilityBadge";
import type { AgentRunState, ExploitabilityAssessment, PatchProposal } from "../types/contracts";

interface Props {
  run: AgentRunState | null;
  busy: boolean;
  onApprove: (patchIds: string[]) => Promise<void>;
  onReject: (patchIds: string[], reason: string) => Promise<void>;
}

const STATUS_STYLE: Record<string, string> = {
  proposed:
    "bg-orange-50 text-orange-700 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/40",
  applied:
    "bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/40",
  validation_failed:
    "bg-red-50 text-red-700 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/40",
  rejected:
    "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-500/15 dark:text-slate-300 dark:border-slate-500/40",
};

function verificationBadges(patch: PatchProposal) {
  const summary = (patch.validation_summary ?? "").toLowerCase();
  return [
    { label: "Syntax OK", ok: summary.includes("syntax=ok") },
    { label: "Tests OK", ok: summary.includes("tests=ok") || summary.includes("tests=skipped") },
    { label: "Re-scan verified", ok: summary.includes("rescan=verified") },
  ];
}

function PatchCard({
  patch,
  assessment,
  busy,
  onApprove,
  onReject,
}: {
  patch: PatchProposal;
  assessment?: ExploitabilityAssessment;
  busy: boolean;
  onApprove: (ids: string[]) => Promise<void>;
  onReject: (ids: string[], reason: string) => Promise<void>;
}) {
  const [confirming, setConfirming] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const pending = patch.status === "proposed";
  const applied = patch.status === "applied";

  return (
    <article className="card animate-fade-up p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`badge ${STATUS_STYLE[patch.status] ?? STATUS_STYLE.proposed}`}>
              {patch.status.replace("_", " ")}
            </span>
            <ExploitabilityBadge assessment={assessment} showScore />
            <span className="badge border-line bg-slate-50 font-mono normal-case text-muted dark:bg-slate-500/10">
              {patch.generator}
            </span>
          </div>
          <p className="mt-2 font-mono text-[12px] font-semibold text-heading">{patch.file_path}</p>
          <p className="mt-0.5 font-mono text-[11px] text-muted">patch {patch.patch_id.slice(0, 8)}</p>
        </div>
      </header>

      {assessment && (
        <div className="mt-3 rounded-lg border border-line bg-surface-alt p-3">
          <p className="text-xs leading-relaxed text-body">{assessment.attack_path_summary}</p>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            <div>
              <p className="label mb-1">Taint sources</p>
              {assessment.taint_sources.length === 0 ? (
                <p className="text-[11px] italic text-muted">None traced.</p>
              ) : (
                <div className="flex flex-wrap gap-1">
                  {assessment.taint_sources.slice(0, 4).map((source) => (
                    <span
                      key={source}
                      className="rounded border border-info-border bg-info-tint px-1.5 py-0.5 font-mono text-[11px] text-info-fg"
                    >
                      {source}
                    </span>
                  ))}
                </div>
              )}
            </div>
            <div>
              <p className="label mb-1">Call chain</p>
              <p className="flex items-start gap-1 font-mono text-[11px] leading-relaxed text-body">
                <GitBranch className="mt-0.5 h-3 w-3 shrink-0 text-sky" />
                {assessment.call_chain.length > 0 ? assessment.call_chain.join(" → ") : "direct call"}
              </p>
            </div>
          </div>
        </div>
      )}

      <div className="mt-3">
        <DiffViewer diff={patch.unified_diff} />
      </div>

      {patch.validation_summary && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          {verificationBadges(patch).map((badge) => (
            <span
              key={badge.label}
              className={`badge ${
                badge.ok
                  ? "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300"
                  : "border-line bg-slate-50 text-muted dark:bg-slate-500/10"
              }`}
            >
              {badge.ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
              {badge.label}
            </span>
          ))}
        </div>
      )}

      {patch.validation_summary && (
        <p className={`mt-1.5 text-[11px] ${applied ? "text-emerald-700 dark:text-emerald-400" : "text-muted"}`}>
          {patch.validation_summary}
        </p>
      )}

      {pending && (
        <footer className="mt-3 border-t border-line pt-3">
          {confirming && (
            <p className="mb-2 flex items-start gap-2 rounded-lg border border-warn-border bg-warn-tint p-2 text-[11px] leading-relaxed text-warn-fg">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              Approval copies the project into an isolated sandbox, applies the diff, checks syntax, runs
              tests when present, re-scans for regressions, then writes with a backup.
            </p>
          )}
          {rejecting ? (
            <div className="flex flex-wrap items-center gap-2">
              <input
                className="input flex-1 text-xs"
                placeholder="Why are you rejecting this fix?"
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
              <button
                type="button"
                className="btn-ghost"
                disabled={busy}
                onClick={() => {
                  void onReject([patch.patch_id], reason || "rejected without a reason");
                  setRejecting(false);
                }}
              >
                <CircleSlash className="h-4 w-4" /> Confirm reject
              </button>
              <button type="button" className="btn-ghost" onClick={() => setRejecting(false)}>
                Cancel
              </button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="btn-warn"
                disabled={busy}
                onClick={() => (confirming ? void onApprove([patch.patch_id]) : setConfirming(true))}
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                {confirming ? "Confirm: validate & apply" : "Approve & verify fix"}
              </button>
              <button type="button" className="btn-ghost" disabled={busy} onClick={() => setRejecting(true)}>
                <CircleSlash className="h-4 w-4" /> Reject
              </button>
            </div>
          )}
        </footer>
      )}
    </article>
  );
}

export default function RemediationCenter({ run, busy, onApprove, onReject }: Props) {
  if (!run) {
    return (
      <div className="card p-10 text-center">
        <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
          <Wrench className="h-6 w-6 text-accent" />
        </div>
        <h2 className="font-display text-base font-bold tracking-[-0.02em] text-heading">Nothing to remediate yet</h2>
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-muted">
          Run the agent first. Proposed fixes land here with their exploitability evidence and a diff you can
          approve or reject.
        </p>
      </div>
    );
  }

  const assessmentByFinding = Object.fromEntries(
    run.assessments.map((assessment) => [assessment.finding_id, assessment]),
  );
  const pending = run.proposed_patches.filter((patch) => patch.status === "proposed");

  return (
    <div className="space-y-4">
      <header className="card flex flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <h2 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Remediation Center</h2>
          <p className="text-[11px] text-muted">
            {run.proposed_patches.length} proposal(s) · {pending.length} awaiting approval ·{" "}
            {run.verified_patch_ids.length} verified
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {pending.length > 1 && (
            <button
              type="button"
              className="btn-warn"
              disabled={busy}
              onClick={() => void onApprove(pending.map((patch) => patch.patch_id))}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Approve all {pending.length}
            </button>
          )}
          <span className="badge border-line bg-slate-50 text-muted dark:bg-slate-500/10">
            writes require approval
          </span>
        </div>
      </header>

      {run.proposed_patches.length === 0 ? (
        <div className="card p-8 text-center">
          <p className="text-sm font-semibold text-heading">No deterministic rewrite was available</p>
          <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-muted">
            The agent never guesses a patch. Findings without a safe rewrite stay open with guidance in the
            Security Report.
          </p>
        </div>
      ) : (
        run.proposed_patches.map((patch) => (
          <PatchCard
            key={patch.patch_id}
            patch={patch}
            assessment={assessmentByFinding[patch.finding_id]}
            busy={busy}
            onApprove={onApprove}
            onReject={onReject}
          />
        ))
      )}
    </div>
  );
}
