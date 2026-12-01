import { useEffect, useMemo, useState } from "react";
import { BadgeAlert, BookOpen, Check, GraduationCap, Loader2, Sparkles, Wrench, X , KeyRound } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { FeedbackVerdict, PatchProposal, UnifiedFinding, VerifiedFeedback } from "../types/contracts";
import { FEEDBACK_OPTIONS, PILLAR_STYLES, SEVERITY_STYLES } from "../types/contracts";
import PatchReviewPanel from "./PatchReviewPanel";

interface Props {
  finding: UnifiedFinding;
  onClose: () => void;
  onFindingChange: (finding: UnifiedFinding) => void;
}

const LINE_RE = /^\s*(\d+)\s*\|\s?(.*)$/;

export default function FindingDetailModal({ finding, onClose, onFindingChange }: Props) {
  const [busy, setBusy] = useState<"ai" | "patch" | "feedback" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [patch, setPatch] = useState<PatchProposal | null>(finding.patch_proposal);
  const [note, setNote] = useState("");
  const [feedback, setFeedback] = useState<VerifiedFeedback | null>(null);

  useEffect(() => {
    setPatch(finding.patch_proposal);
    setError(null);
    setFeedback(null);
    setNote("");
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

  const [explanation, setExplanation] = useState<string | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explainError, setExplainError] = useState<string | null>(null);

  const explainWithProvider = async () => {
    setExplainBusy(true);
    setExplainError(null);
    try {
      const result = await api.explainFinding(finding.finding_id);
      setExplanation(result.explanation);
    } catch (caught) {
      setExplainError(caught instanceof ApiError ? caught.message : "Explanation failed");
    } finally {
      setExplainBusy(false);
    }
  };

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

  const submitFeedback = async (verdict: FeedbackVerdict) => {
    setBusy("feedback");
    setError(null);
    try {
      setFeedback(await api.submitFeedback(finding.finding_id, verdict, note));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save your verdict");
    } finally {
      setBusy(null);
    }
  };

  const ai = finding.ai_investigation;

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-navy/35 backdrop-blur-sm"
      onClick={onClose}
    >
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={`Finding detail: ${finding.title}`}
        className="h-full w-full max-w-2xl animate-fade-up overflow-y-auto border-l border-line bg-surface shadow-drawer"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 z-10 border-b border-line bg-surface px-5 py-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <span className={`badge ${SEVERITY_STYLES[finding.severity].badge}`}>
                  <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLES[finding.severity].dot}`} />
                  {finding.severity}
                </span>
                <span className="badge border-line bg-slate-50 text-slate-600 dark:bg-slate-500/10 dark:text-slate-300">
                  {finding.confidence} confidence
                </span>
                <span className={`badge ${PILLAR_STYLES[finding.pillar].badge}`}>
                  <span className={`h-1.5 w-1.5 rounded-full ${PILLAR_STYLES[finding.pillar].dot}`} />
                  {PILLAR_STYLES[finding.pillar].label}
                </span>
                <span className="badge border-line bg-slate-50 font-mono text-info-fg dark:bg-slate-500/10">
                  {finding.source}
                </span>
                {finding.evidence.cwe_id && (
                  <a
                    href={`https://cwe.mitre.org/data/definitions/${finding.evidence.cwe_id.replace("CWE-", "")}.html`}
                    target="_blank"
                    rel="noreferrer"
                    className="badge border-info-border bg-info-tint font-mono text-info-fg hover:underline"
                  >
                    {finding.evidence.cwe_id}
                  </a>
                )}
              </div>
              <h2 className="text-lg font-bold leading-tight text-heading">{finding.title}</h2>
              <p className="mt-1 font-mono text-xs text-muted">
                {finding.evidence.file_path}:{finding.evidence.start_line}
                {finding.evidence.end_line !== finding.evidence.start_line ? `-${finding.evidence.end_line}` : ""} ·{" "}
                {finding.evidence.rule_id}
              </p>
            </div>
            <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close details">
              <X className="h-4 w-4" />
            </button>
          </div>
        </header>

        <div className="space-y-5 p-5">
          <section>
            <h3 className="label mb-2">Evidence</h3>
            <div className="code-block py-2 font-mono text-[12px] leading-5 text-body">
              {snippetRows.map((row) => (
                <span key={row.key} className={`code-line ${row.vulnerable ? "code-vulnerable" : ""}`}>
                  <span className="code-gutter">{row.lineNumber ?? ""}</span>
                  {row.code}
                </span>
              ))}
            </div>
            <p className="mt-2 text-xs leading-relaxed text-body">{finding.description}</p>
          </section>

          <section className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <h3 className="label mb-1.5 flex items-center gap-1.5">
                <BadgeAlert className="h-3.5 w-3.5 text-flame" /> Why it matters
              </h3>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-body">{finding.why_it_matters}</p>
            </div>
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <h3 className="label mb-1.5 flex items-center gap-1.5">
                <BookOpen className="h-3.5 w-3.5 text-sky" /> Deterministic remediation
              </h3>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-body">
                {finding.deterministic_remediation}
              </p>
            </div>
          </section>

          <section className="rounded-lg border border-line bg-surface p-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="label flex items-center gap-1.5">
                  <GraduationCap className="h-3.5 w-3.5 text-sky" /> Developer verdict
                </h3>
                <p className="mt-1 max-w-md text-[11px] leading-relaxed text-muted">
                  Only your verdict feeds the learning loop. It is keyed by a location-free fingerprint, so it
                  calibrates the next occurrence of this rule — never this file only.
                </p>
              </div>
              {feedback && (
                <span className="badge border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300">
                  <Check className="h-3 w-3" /> recorded {feedback.verdict.replace(/_/g, " ")}
                </span>
              )}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              {FEEDBACK_OPTIONS.map((option) => (
                <button
                  key={option.verdict}
                  type="button"
                  className="btn-ghost"
                  title={option.hint}
                  disabled={busy !== null}
                  onClick={() => void submitFeedback(option.verdict)}
                >
                  {busy === "feedback" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Check className="h-3.5 w-3.5 text-sky" />
                  )}
                  {option.label}
                </button>
              ))}
            </div>
            <input
              className="input mt-2 text-xs"
              placeholder="Optional note: why is this verdict right? (stored with the label)"
              value={note}
              maxLength={500}
              onChange={(event) => setNote(event.target.value)}
            />
            {feedback && (
              <p className="mt-1.5 font-mono text-[11px] text-muted">
                {feedback.pillar} · {feedback.rule_id} · fingerprint {feedback.fingerprint}
              </p>
            )}
          </section>

          <section className="rounded-lg border border-line bg-surface p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="label flex items-center gap-1.5">
                  <Sparkles className="h-3.5 w-3.5 text-flame" /> AI investigation
                </h3>
                <p className="mt-1 text-[11px] text-muted">
                  Optional, evidence-grounded. AI never decides whether a vulnerability exists.
                </p>
              </div>
              <button type="button" className="btn-ghost" onClick={investigate} disabled={busy !== null}>
                {busy === "ai" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4 text-flame" />}
                Investigate with AI
              </button>
            </div>
            {ai.status !== "not_requested" && (
              <div className="mt-3 space-y-2 border-t border-dashed border-line pt-3">
                <p className="flex flex-wrap items-center gap-2 text-[11px] font-bold uppercase tracking-wide text-muted">
                  {ai.status}
                  {ai.provider ? <span className="font-mono normal-case text-info-fg">· {ai.provider}</span> : null}
                  {ai.status === "completed" && (
                    <span
                      className={`badge ${
                        ai.validated_against_evidence
                          ? "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300"
                          : "border-warn-border bg-warn-tint text-warn-fg"
                      }`}
                    >
                      {ai.validated_against_evidence ? "verified against evidence" : "unverified"}
                    </span>
                  )}
                </p>
                {ai.risk_analysis && (
                  <p className="whitespace-pre-wrap text-sm leading-relaxed text-body">{ai.risk_analysis}</p>
                )}
                {ai.remediation_guidance && (
                  <p className="whitespace-pre-wrap text-sm leading-relaxed text-muted">{ai.remediation_guidance}</p>
                )}
              </div>
            )}
          </section>


          <section className="rounded-lg border border-line bg-surface p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="label flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5 text-flame" /> Explain with your AI provider
                </h3>
                <p className="mt-1 text-[11px] text-muted">
                  Sends only this snippet and its rule metadata, using the key you configured in Settings.
                </p>
              </div>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => void explainWithProvider()}
                disabled={explainBusy}
              >
                {explainBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4 text-flame" />}
                Explain with AI
              </button>
            </div>
            {explainError && (
              <p className="mt-2 border-t border-dashed border-line pt-2 text-[11px] text-red-600 dark:text-red-400">
                {explainError}
              </p>
            )}
            {explanation && (
              <p className="mt-3 whitespace-pre-wrap border-t border-dashed border-line pt-3 text-sm leading-relaxed text-body">
                {explanation}
              </p>
            )}
          </section>

          <section>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h3 className="label flex items-center gap-1.5">
                <Wrench className="h-3.5 w-3.5 text-flame" /> Verified remediation
              </h3>
              {!patch && (
                <button type="button" className="btn-primary" onClick={propose} disabled={busy !== null}>
                  {busy === "patch" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Wrench className="h-4 w-4" />}
                  Propose patch
                </button>
              )}
            </div>
            {patch ? (
              <PatchReviewPanel
                patch={patch}
                onUpdated={(result) => {
                  const updated: PatchProposal = { ...patch, status: result.status };
                  setPatch(updated);
                  onFindingChange({ ...finding, patch_proposal: updated });
                }}
              />
            ) : (
              <p className="rounded-lg border border-dashed border-line bg-surface-alt p-3 text-[11px] leading-relaxed text-muted">
                No patch yet. Proposals are generated deterministically with LibCST and are never written to disk
                until you approve them and the sandbox validation passes.
              </p>
            )}
            {error && <p className="mt-2 text-xs font-medium text-red-600 dark:text-red-400">{error}</p>}
          </section>
        </div>
      </aside>
    </div>
  );
}
