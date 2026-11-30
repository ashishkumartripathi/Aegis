import { useState } from "react";
import { AlertTriangle, CheckCircle2, CircleSlash, Loader2, ShieldCheck, XCircle } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { PatchApprovalResult, PatchProposal, ValidationStep } from "../types/contracts";

interface Props {
  patch: PatchProposal;
  onUpdated: (result: PatchApprovalResult | { status: PatchProposal["status"] }) => void;
}

const STEP_LABELS: Record<string, string> = {
  path_containment: "Path contained",
  target_file: "File located",
  apply_diff: "Diff applied",
  workspace: "Sandbox ready",
  syntax: "Syntax OK",
  tests: "Tests OK",
  rescan: "Re-scan verified",
  applied: "Written to disk",
};

function DiffView({ diff }: { diff: string }) {
  return (
    <pre className="max-h-72 overflow-auto rounded-lg border border-code-border bg-code-bg py-2 font-mono text-[12px] leading-5">
      {diff.split("\n").map((line, index) => {
        const kind =
          line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")
            ? "meta"
            : line.startsWith("+")
              ? "add"
              : line.startsWith("-")
                ? "del"
                : "context";
        const className =
          kind === "meta" ? "diff-meta" : kind === "add" ? "diff-add" : kind === "del" ? "diff-del" : "";
        return (
          <span key={index} className={`diff-line ${className}`}>
            {line || " "}
          </span>
        );
      })}
    </pre>
  );
}

function StepRow({ step }: { step: ValidationStep }) {
  return (
    <li className="flex items-start gap-2 py-1">
      {step.ok ? (
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
      ) : (
        <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
      )}
      <div className="min-w-0">
        <p className="font-mono font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-muted">
          {STEP_LABELS[step.stage] ?? step.stage}
        </p>
        <p className="break-words text-[11px] text-body">{step.detail}</p>
      </div>
    </li>
  );
}

export default function PatchReviewPanel({ patch, onUpdated }: Props) {
  const [busy, setBusy] = useState<"approve" | "reject" | null>(null);
  const [result, setResult] = useState<PatchApprovalResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);

  const approve = async () => {
    setBusy("approve");
    setError(null);
    try {
      const response = await api.approvePatch(patch.patch_id);
      setResult(response);
      onUpdated(response);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Approval failed");
    } finally {
      setBusy(null);
      setConfirming(false);
    }
  };

  const reject = async () => {
    setBusy("reject");
    setError(null);
    try {
      const response = await api.rejectPatch(patch.patch_id);
      onUpdated({ status: response.status });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Rejection failed");
    } finally {
      setBusy(null);
    }
  };

  const applied = result?.applied ?? patch.status === "applied";
  const failed = result?.status === "validation_failed" || patch.status === "validation_failed";

  return (
    <div className="rounded-xl border border-line bg-surface-alt p-4">
      <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Proposed patch</h4>
          <p className="font-mono text-[11px] text-muted">
            {patch.file_path} · generator {patch.generator} ·{" "}
            <span className="font-semibold uppercase text-warn-fg">{patch.status}</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!applied && patch.status !== "rejected" && (
            <button type="button" className="btn-ghost" onClick={reject} disabled={busy !== null}>
              {busy === "reject" ? <Loader2 className="h-4 w-4 animate-spin" /> : <CircleSlash className="h-4 w-4" />}
              Reject
            </button>
          )}
          {!applied && patch.status !== "rejected" && (
            <button
              type="button"
              className="btn-warn"
              onClick={() => (confirming ? approve() : setConfirming(true))}
              disabled={busy !== null}
            >
              {busy === "approve" ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              {confirming ? "Confirm: validate & apply" : "Approve & validate patch"}
            </button>
          )}
          {applied && (
            <span className="badge border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300">
              <CheckCircle2 className="h-3 w-3" /> Applied
            </span>
          )}
        </div>
      </header>

      {confirming && !applied && (
        <p className="mb-3 flex items-start gap-2 rounded-lg border border-warn-border bg-warn-tint p-2.5 text-[11px] leading-relaxed text-warn-fg">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          Approval copies the project into an isolated sandbox, applies the diff, checks syntax, runs pytest when
          tests exist, re-scans for regressions and only then writes to your repository. A backup file is kept next
          to the original.
        </p>
      )}

      <DiffView diff={patch.unified_diff} />

      {(result || patch.validation_summary) && (
        <div className="mt-3">
          <p
            className={`mb-2 flex items-center gap-2 text-xs font-bold ${
              applied ? "text-emerald-700 dark:text-emerald-400" : failed ? "text-red-600 dark:text-red-400" : "text-body"
            }`}
          >
            {applied ? <CheckCircle2 className="h-4 w-4" /> : failed ? <XCircle className="h-4 w-4" /> : null}
            {result?.validation_summary ?? patch.validation_summary}
          </p>

          {result && result.steps.length > 0 && (
            <>
              <div className="mb-2 flex flex-wrap gap-1.5">
                {result.steps
                  .filter((step) => step.stage !== "applied")
                  .map((step, index) => (
                    <span
                      key={`${step.stage}-${index}`}
                      className={`badge ${
                        step.ok
                          ? "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300"
                          : "border-red-300 bg-red-50 text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300"
                      }`}
                    >
                      {step.ok ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                      {STEP_LABELS[step.stage] ?? step.stage}
                    </span>
                  ))}
              </div>
              <ul className="rounded-lg border border-line bg-surface p-2">
                {result.steps.map((step, index) => (
                  <StepRow key={`${step.stage}-detail-${index}`} step={step} />
                ))}
              </ul>
            </>
          )}
        </div>
      )}

      {error && <p className="mt-2 text-xs font-medium text-red-600 dark:text-red-400">{error}</p>}
    </div>
  );
}
