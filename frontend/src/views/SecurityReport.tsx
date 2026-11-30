import { ArrowRight, CheckCircle2, Download, FileJson, FileText, ShieldAlert, TrendingUp } from "lucide-react";
import { api } from "../api/client";
import ExploitabilityBadge from "../components/ExploitabilityBadge";
import type { AgentRunState, ScanReport } from "../types/contracts";
import { PHASE_LABELS } from "../types/contracts";

interface Props {
  run: AgentRunState | null;
  report: ScanReport | null;
}

export default function SecurityReport({ run, report }: Props) {
  if (!run) {
    return (
      <div className="card p-10 text-center">
        <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
          <FileText className="h-6 w-6 text-accent" />
        </div>
        <h2 className="text-base font-bold text-heading">No audit to report yet</h2>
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

  return (
    <div className="space-y-4">
      <section className="card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-heading">Security report</h2>
            <p className="mt-0.5 max-w-2xl text-[11px] leading-relaxed text-muted">{run.goal}</p>
            <p className="mt-1 font-mono text-[10px] text-muted">
              {run.target_path} · run {run.run_id.slice(0, 8)}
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
            <p className="font-mono text-3xl font-bold text-heading">{run.initial_health_score}</p>
          </div>
          <ArrowRight className="h-5 w-5 text-muted" />
          <div>
            <p className="label">Current health</p>
            <p className="font-mono text-3xl font-bold text-[#F58220]">{run.current_health_score}</p>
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
            { label: "Unresolved risks", value: run.unresolved_finding_ids.length },
          ].map((item) => (
            <div key={item.label} className="rounded-lg border border-line bg-surface p-2.5">
              <dt className="label">{item.label}</dt>
              <dd className="mt-1 font-mono text-lg font-bold text-heading">{item.value}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="card p-4">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-heading">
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
                  <p className="mt-1 font-mono text-[10px] text-muted">{patch.validation_summary}</p>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section className="card p-4">
        <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-heading">
          <ShieldAlert className="h-4 w-4 text-flame" /> Unresolved / accepted risks
        </h3>
        {run.unresolved_finding_ids.length === 0 ? (
          <p className="text-xs text-muted">Every assessed finding was remediated or closed.</p>
        ) : (
          <ul className="space-y-2">
            {run.unresolved_finding_ids.map((findingId) => (
              <li
                key={findingId}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#FDBA74] bg-[#FFF7ED] p-2.5 dark:border-orange-500/40 dark:bg-orange-500/10"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] font-semibold text-[#C2410C] dark:text-orange-300">
                    {findingLabel(findingId)}
                  </span>
                  <ExploitabilityBadge assessment={assessmentFor(findingId)} />
                </div>
                <span className="text-[10px] uppercase tracking-wide text-[#9A3412] dark:text-orange-200">
                  accepted risk
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card overflow-hidden">
        <header className="border-b border-line p-4">
          <h3 className="text-sm font-bold text-heading">Agent decision audit log</h3>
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
                    className="whitespace-nowrap px-3 py-2 text-[10px] font-bold uppercase tracking-[0.1em] text-heading"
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
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] text-info-fg">
                    {step.tool_selected ?? "—"}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 uppercase text-muted">{step.status}</td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] text-muted">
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
