import { useEffect, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Download,
  FileJson,
  FileText,
  GraduationCap,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import { api } from "../api/client";
import ExploitabilityBadge from "../components/ExploitabilityBadge";
import type { AgentRunState, FeedbackStats, ScanReport, UnifiedFinding } from "../types/contracts";
import { PHASE_LABELS, SEVERITY_STYLES } from "../types/contracts";

interface Props {
  run: AgentRunState | null;
  report: ScanReport | null;
}

function LearningCard() {
  const [stats, setStats] = useState<FeedbackStats | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .feedbackStats()
      .then((value) => {
        if (!cancelled) setStats(value);
      })
      .catch(() => {
        if (!cancelled) setError(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const rows = [
    { label: "Verified verdicts", value: stats?.total ?? 0 },
    { label: "Confirmed issues", value: stats?.confirmed_vulnerability ?? 0 },
    { label: "Confirmed hallucinations", value: stats?.confirmed_hallucination ?? 0 },
    { label: "False positives", value: stats?.false_positive ?? 0 },
    { label: "Accepted risks", value: stats?.accepted_risk ?? 0 },
    { label: "Distinct fingerprints", value: stats?.distinct_fingerprints ?? 0 },
  ];

  return (
    <section className="card p-4">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
            <GraduationCap className="h-4 w-4 text-sky" /> Continuous learning &amp; dataset health
          </h3>
          <p className="mt-0.5 max-w-xl text-[11px] leading-relaxed text-muted">
            Every row is a developer verdict keyed by a location-free fingerprint. Confidence calibration and the
            JSONL export read this table only — no model output ever becomes a label.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="badge border-line bg-slate-50 text-muted dark:bg-slate-500/10">
            protect {stats?.protect ?? 0} · verify {stats?.verify ?? 0}
          </span>
          <a className="btn-warn" href={api.feedbackExportUrl()} download>
            <Download className="h-4 w-4" /> Export JSONL
          </a>
        </div>
      </header>

      {error ? (
        <p className="mt-3 text-[11px] text-muted">Feedback statistics are unavailable right now.</p>
      ) : (
        <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {rows.map((row) => (
            <div key={row.label} className="rounded-lg border border-line bg-surface p-2.5">
              <dt className="label">{row.label}</dt>
              <dd className="mt-1 font-mono font-display text-lg font-bold tracking-[-0.02em] text-heading">{row.value}</dd>
            </div>
          ))}
        </dl>
      )}

      <p className="mt-2 font-mono text-[11px] text-muted">
        {stats?.last_recorded_at
          ? `last verdict ${new Date(stats.last_recorded_at).toLocaleString()}`
          : "no verdict recorded yet — use Confirm issue / False positive on any finding"}
      </p>
    </section>
  );
}

export default function SecurityReport({ run, report }: Props) {
  if (!run) {
    return (
      <div className="card p-10 text-center">
        <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
          <FileText className="h-6 w-6 text-accent" />
        </div>
        <h2 className="font-display text-base font-bold tracking-[-0.02em] text-heading">No audit to report yet</h2>
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-muted">
          The security report is generated from a completed agent run: initial → current health, verified
          fixes with before/after proof, accepted risks and the full decision log.
        </p>
      </div>
    );
  }

  const scanId = run.scan_id ?? report?.scan_id;
  const delta = run.current_health_score - run.initial_health_score;
  const findingLabel = (findingId: string) => {
    const finding = report?.findings.find((item) => item.finding_id === findingId);
    return finding ? `${finding.evidence.file_path}:${finding.evidence.start_line}` : findingId.slice(0, 8);
  };
  const assessmentFor = (findingId: string) => run.assessments.find((a) => a.finding_id === findingId);
  const applied = run.proposed_patches.filter((patch) => patch.status === "applied");

  // The run carries the full findings; fall back to ids for runs recorded before
  // that field existed so an old report still renders everything it knows.
  const unresolved: UnifiedFinding[] =
    run.unresolved_findings.length > 0
      ? run.unresolved_findings
      : run.unresolved_finding_ids
          .map((id) => report?.findings.find((item) => item.finding_id === id))
          .filter((item): item is UnifiedFinding => Boolean(item));

  return (
    <div className="space-y-4">
      <section className="card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Security report</h2>
            <p className="mt-0.5 max-w-2xl text-[11px] leading-relaxed text-muted">{run.goal}</p>
            <p className="mt-1 font-mono text-[11px] text-muted">
              {run.target_path} · run {run.run_id.slice(0, 8)}
              {run.post_scan_id ? ` · post-patch scan ${run.post_scan_id.slice(0, 8)}` : ""}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {scanId && (
              <>
                <a className="btn-ghost" href={api.exportUrl(scanId, "json")} download>
                  <FileJson className="h-4 w-4 text-accent" /> JSON
                </a>
                <a className="btn-ghost" href={api.exportUrl(scanId, "html")} download>
                  <Download className="h-4 w-4 text-accent" /> HTML
                </a>
              </>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-4 rounded-xl border border-line bg-surface-alt p-4">
          <div>
            <p className="label">Initial health</p>
            <p className="metric text-3xl text-heading">{run.initial_health_score}</p>
          </div>
          <ArrowRight className="h-5 w-5 text-muted" />
          <div>
            <p className="label">Current health</p>
            <p className="metric text-3xl text-[#F58220]">{run.current_health_score}</p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <span
              className={`badge ${
                delta > 0
                  ? "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300"
                  : "border-line bg-slate-50 text-muted dark:bg-slate-500/10"
              }`}
            >
              <TrendingUp className="h-3 w-3" />
              {delta >= 0 ? `+${delta}` : delta} points
            </span>
            <span className="badge border-line bg-slate-50 uppercase text-body dark:bg-slate-500/10">
              {run.status.replace("_", " ")}
            </span>
          </div>
        </div>

        <dl className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          {[
            { label: "Findings assessed", value: run.assessments.length },
            { label: "Exploitable", value: run.assessments.filter((a) => a.verdict === "exploitable").length },
            { label: "Verified fixes", value: run.verified_patch_ids.length },
            { label: "Unresolved risks", value: unresolved.length },
          ].map((item) => (
            <div key={item.label} className="rounded-lg border border-line bg-surface p-2.5">
              <dt className="label">{item.label}</dt>
              <dd className="mt-1 font-mono font-display text-lg font-bold tracking-[-0.02em] text-heading">{item.value}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="card p-4">
        <h3 className="mb-3 flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
          <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" /> Verified fixes
        </h3>
        {applied.length === 0 ? (
          <p className="text-xs text-muted">No patch has been applied and verified yet.</p>
        ) : (
          <ul className="space-y-2">
            {applied.map((patch) => {
              const assessment = assessmentFor(patch.finding_id);
              return (
                <li key={patch.patch_id} className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="badge border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300">
                      applied
                    </span>
                    <span className="font-mono text-[12px] font-semibold text-heading">{patch.file_path}</span>
                    <ExploitabilityBadge assessment={assessment} />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-body">
                    {assessment?.attack_path_summary ?? "Fix verified by sandbox validation and re-scan."}
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-muted">{patch.validation_summary}</p>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="card overflow-hidden">
        <header className="border-b border-line p-4">
          <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
            <ShieldAlert className="h-4 w-4 text-flame" /> Unresolved / accepted risks
          </h3>
          <p className="mt-0.5 text-[11px] text-muted">
            {unresolved.length === 0
              ? "The post-patch re-scan found no remaining critical, high or exploitable finding."
              : `${unresolved.length} finding(s) are still open in the repository after this run. This table is the post-patch re-scan, not an assumption.`}
          </p>
        </header>

        {unresolved.length === 0 ? (
          <p className="p-4 text-xs text-muted">
            Every finding at or above the risk threshold was remediated or closed by the re-scan.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead>
                <tr className="bg-head-bg">
                  {["Severity", "Verdict", "Location", "Risk", "Remediation"].map((heading) => (
                    <th
                      key={heading}
                      className="whitespace-nowrap px-3 py-2 font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-heading"
                    >
                      {heading}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {unresolved.map((finding) => {
                  const assessment = assessmentFor(finding.finding_id);
                  return (
                    <tr key={finding.finding_id} className="border-t border-line bg-surface align-top">
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <span className={`badge ${SEVERITY_STYLES[finding.severity].badge}`}>
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLES[finding.severity].dot}`}
                          />
                          {finding.severity}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <ExploitabilityBadge assessment={assessment} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[12.5px] text-body">
                        {finding.evidence.file_path}
                        <span className="text-muted">:</span>
                        {finding.evidence.start_line}
                        <span className="ml-1 text-[11px] text-muted">{finding.evidence.rule_id}</span>
                      </td>
                      <td className="px-3 py-2.5">
                        <p className="font-semibold text-heading">{finding.title}</p>
                        <p className="mt-0.5 line-clamp-2 text-[11px] text-muted">
                          {finding.description}
                        </p>
                      </td>
                      <td className="px-3 py-2.5">
                        <details className="group">
                          <summary className="cursor-pointer text-[11px] font-semibold text-info-fg marker:content-none">
                            Show guidance
                          </summary>
                          <p className="mt-1 max-w-md whitespace-pre-wrap text-[11px] leading-relaxed text-body">
                            {finding.deterministic_remediation}
                          </p>
                        </details>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {run.rejected_patch_ids.length > 0 && (
          <p className="border-t border-line px-4 py-2 text-[11px] text-muted">
            {run.rejected_patch_ids.length} proposed patch(es) were rejected by the developer and are included
            above as accepted risk.
          </p>
        )}
      </section>

      <LearningCard />

      <section className="card overflow-hidden">
        <header className="border-b border-line p-4">
          <h3 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Agent decision audit log</h3>
          <p className="text-[11px] text-muted">
            {run.steps.length} recorded decisions, each with its tool, evidence and permission state.
          </p>
        </header>
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-xs">
            <thead>
              <tr className="bg-head-bg">
                {["#", "Phase", "Action", "Tool", "Status", "Time"].map((heading) => (
                  <th
                    key={heading}
                    className="whitespace-nowrap px-3 py-2 font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-heading"
                  >
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {run.steps.map((step) => (
                <tr key={step.step_id} className="border-t border-line bg-surface align-top">
                  <td className="px-3 py-2 font-mono text-muted">{String(step.step_number).padStart(2, "0")}</td>
                  <td className="whitespace-nowrap px-3 py-2 font-semibold text-heading">
                    {PHASE_LABELS[step.phase]}
                  </td>
                  <td className="px-3 py-2 text-body">{step.current_action}</td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-info-fg">
                    {step.tool_selected ?? "—"}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 uppercase text-muted">{step.status}</td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-muted">
                    {new Date(step.timestamp).toLocaleTimeString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
