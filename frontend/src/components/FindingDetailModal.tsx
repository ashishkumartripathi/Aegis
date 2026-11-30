import { useEffect, useMemo, useState } from "react";
import {
  BadgeAlert,
  BookOpen,
  Loader2,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import type { PatchProposal, UnifiedFinding } from "../types/contracts";
import { SEVERITY_STYLES } from "../types/contracts";
import PatchReviewPanel from "./PatchReviewPanel";

interface Props {
  finding: UnifiedFinding;
  onClose: () => void;
  onFindingChange: (finding: UnifiedFinding) => void;
}

const LINE_RE = /^\s*(\d+)\s*\|\s?(.*)$/;

export default function FindingDetailModal({ finding, onClose, onFindingChange }: Props) {
  const [busy, setBusy] = useState<"ai" | "patch" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [patch, setPatch] = useState<PatchProposal | null>(finding.patch_proposal);

  useEffect(() => {
    setPatch(finding.patch_proposal);
    setError(null);
  }, [finding.finding_id, finding.patch_proposal]);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onClose]);

  const snippetRows = useMemo(() => {
    return finding.evidence.code_snippet.split("\n").map((row, index) => {
      const match = row.match(LINE_RE);
      const lineNumber = match ? Number(match[1]) : null;
      const code = match ? match[2] : row;
      const vulnerable =
        lineNumber !== null &&
        lineNumber >= finding.evidence.start_line &&
        lineNumber <= finding.evidence.end_line;
      return { key: index, lineNumber, code, vulnerable };
    });
  }, [finding.evidence]);

  const investigate = async () => {
    setBusy("ai");
    setError(null);
    try {
      const updated = await api.investigate(finding.finding_id);
      onFindingChange(updated);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "AI investigation failed");
    } finally {
      setBusy(null);
    }
  };

  const propose = async () => {
    setBusy("patch");
    setError(null);
    try {
      const proposal = await api.proposePatch(finding.finding_id);
      setPatch(proposal);
      onFindingChange({ ...finding, patch_proposal: proposal });
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not generate a patch");
    } finally {
      setBusy(null);
    }
  };

  const ai = finding.ai_investigation;
  const style = SEVERITY_STYLES[finding.severity];

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/50 backdrop-blur-sm" onClick={onClose}>
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={`Finding detail: ${finding.title}`}
        className="h-full w-full max-w-2xl overflow-y-auto border-l border-slate-200 bg-white shadow-2xl animate-fade-up dark:border-slate-800 dark:bg-ink-900"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-slate-200 bg-white/95 p-5 backdrop-blur dark:border-slate-800 dark:bg-ink-900/95">
          <div className="min-w-0">
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className={`badge ${style.badge}`}>{finding.severity}</span>
              <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                {finding.confidence} confidence
              </span>
              <span className="badge bg-slate-500/10 font-mono text-slate-600 ring-slate-500/20 dark:text-slate-300">
                {finding.source}
              </span>
              {finding.evidence.cwe_id && (
                <a
                  href={`https://cwe.mitre.org/data/definitions/${finding.evidence.cwe_id.replace("CWE-", "")}.html`}
                  target="_blank"
                  rel="noreferrer"
                  className="badge bg-cyan-500/10 text-cyan-600 ring-cyan-500/20 hover:underline dark:text-cyan-300"
                >
                  {finding.evidence.cwe_id}
                </a>
              )}
            </div>
            <h2 className="text-lg font-semibold leading-tight text-slate-900 dark:text-white">{finding.title}</h2>
            <p className="mt-1 font-mono text-xs text-slate-500">
              {finding.evidence.file_path}:{finding.evidence.start_line}
              {finding.evidence.end_line !== finding.evidence.start_line ? `-${finding.evidence.end_line}` : ""} ·{" "}
              {finding.evidence.rule_id}
            </p>
          </div>
          <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close details">
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="space-y-5 p-5">
          <section>
            <h3 className="label mb-2">Evidence</h3>
            <div className="overflow-x-auto rounded-lg border border-slate-800 bg-ink-950 py-2 font-mono text-[12px] leading-5 text-slate-200">
              {snippetRows.map((row) => (
                <span key={row.key} className={`code-line ${row.vulnerable ? "code-vulnerable" : ""}`}>
                  <span className="code-gutter">{row.lineNumber ?? ""}</span>
                  {row.code}
                </span>
              ))}
            </div>
            <p className="mt-2 text-xs text-slate-500">{finding.description}</p>
          </section>

          <section className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
              <h3 className="label mb-1 flex items-center gap-1.5">
                <BadgeAlert className="h-3.5 w-3.5" /> Why it matters
              </h3>
              <p className="whitespace-pre-wrap text-sm text-slate-700 dark:text-slate-300">{finding.why_it_matters}</p>
            </div>
            <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
              <h3 className="label mb-1 flex items-center gap-1.5">
                <BookOpen className="h-3.5 w-3.5" /> Deterministic remediation
              </h3>
              <p className="whitespace-pre-wrap text-sm text-slate-700 dark:text-slate-300">
                {finding.deterministic_remediation}
              </p>
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="label flex items-center gap-1.5">
                  <Sparkles className="h-3.5 w-3.5" /> AI investigation
                </h3>
                <p className="mt-1 text-xs text-slate-500">
                  Optional, evidence-grounded. AI never decides whether a vulnerability exists.
                </p>
              </div>
              <button type="button" className="btn-ghost" onClick={investigate} disabled={busy !== null}>
                {busy === "ai" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
                Investigate with AI
              </button>
            </div>
            {ai.status !== "not_requested" && (
              <div className="mt-3 space-y-2 border-t border-dashed border-slate-200 pt-3 dark:border-slate-700">
                <p className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
                  {ai.status}
                  {ai.provider ? ` · ${ai.provider}` : ""}
                  {ai.status === "completed" && (
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] ${
                        ai.validated_against_evidence
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                      }`}
                    >
                      {ai.validated_against_evidence ? "verified against evidence" : "unverified"}
                    </span>
                  )}
                </p>
                {ai.risk_analysis && (
                  <p className="whitespace-pre-wrap text-sm text-slate-700 dark:text-slate-300">{ai.risk_analysis}</p>
                )}
                {ai.remediation_guidance && (
                  <p className="whitespace-pre-wrap text-sm text-slate-600 dark:text-slate-400">
                    {ai.remediation_guidance}
                  </p>
                )}
              </div>
            )}
          </section>

          <section>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h3 className="label flex items-center gap-1.5">
                <Wrench className="h-3.5 w-3.5" /> Verified remediation
              </h3>
              {!patch && (
                <button type="button" className="btn-ghost" onClick={propose} disabled={busy !== null}>
                  {busy === "patch" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Wrench className="h-4 w-4" />}
                  Propose patch
                </button>
              )}
            </div>
            {patch ? (
              <PatchReviewPanel
                patch={patch}
                onUpdated={(result) => {
                  const nextStatus = result.status;
                  const updated: PatchProposal = { ...patch, status: nextStatus };
                  setPatch(updated);
                  onFindingChange({ ...finding, patch_proposal: updated });
                }}
              />
            ) : (
              <p className="rounded-lg border border-dashed border-slate-300 p-3 text-xs text-slate-500 dark:border-slate-700">
                No patch yet. Proposals are generated deterministically with LibCST and are never written to disk
                until you approve them and the sandbox validation passes.
              </p>
            )}
            {error && <p className="mt-2 text-xs text-red-500">{error}</p>}
          </section>
        </div>
      </aside>
    </div>
  );
}
