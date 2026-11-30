import { useState } from "react";
import { AlertTriangle, CheckCircle2, CircleSlash, Loader2, ShieldCheck, XCircle } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { PatchApprovalResult, PatchProposal, ValidationStep } from "../types/contracts";

interface Props {
  patch: PatchProposal;
  onUpdated: (result: PatchApprovalResult | { status: PatchProposal["status"] }) => void;
}

function DiffView({ diff }: { diff: string }) {
  return (
    <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-ink-950 py-2 text-[12px] leading-5">
      {diff.split("\n").map((line, index) => {
        const kind = line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")
          ? "meta"
          : line.startsWith("+")
            ? "add"
            : line.startsWith("-")
              ? "del"
              : "context";
        return (
          <span
            key={index}
            className={`code-line ${
              kind === "meta" ? "diff-meta" : kind === "add" ? "diff-add" : kind === "del" ? "diff-del" : ""
            }`}
          >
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
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
      ) : (
        <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
      )}
      <div className="min-w-0">
        <p className="font-mono text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">{step.stage}</p>
        <p className="break-words text-xs text-slate-700 dark:text-slate-300">{step.detail}</p>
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
    <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-4 dark:border-slate-800 dark:bg-ink-950/40">
      <header className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-sm font-semibold text-slate-900 dark:text-white">Proposed patch</h4>
          <p className="font-mono text-[11px] text-slate-500">
            {patch.file_path} · generator {patch.generator} · <span className="uppercase">{patch.status}</span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          {!applied && patch.status !== "rejected" && (
            <button type="button" className="btn-ghost" onClick={reject} disabled={busy !== null}>
              {busy === "reject" ? <Loader2 className="h-4 w-4 animate-spin" /> : <CircleSlash className="h-4 w-4" />}
              Reject
            </button>
          )}
          {!applied && patch.status !== "rejected" && (
            <button
              type="button"
              className="btn-primary"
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
            <span className="badge bg-emerald-500/15 text-emerald-600 ring-emerald-500/30 dark:text-emerald-400">
              <CheckCircle2 className="h-3 w-3" /> applied
            </span>
          )}
        </div>
      </header>

      {confirming && !applied && (
        <p className="mb-2 flex items-start gap-2 rounded-lg bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300">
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
            className={`mb-1 flex items-center gap-2 text-xs font-semibold ${
              applied ? "text-emerald-600 dark:text-emerald-400" : failed ? "text-red-500" : "text-slate-500"
            }`}
          >
            {applied ? <CheckCircle2 className="h-4 w-4" /> : failed ? <XCircle className="h-4 w-4" /> : null}
            {result?.validation_summary ?? patch.validation_summary}
          </p>
          {result && result.steps.length > 0 && (
            <ul className="rounded-lg border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-ink-900">
              {result.steps.map((step, index) => (
                <StepRow key={`${step.stage}-${index}`} step={step} />
              ))}
            </ul>
          )}
        </div>
      )}

      {error && <p className="mt-2 text-xs text-red-500">{error}</p>}
    </div>
  );
}
