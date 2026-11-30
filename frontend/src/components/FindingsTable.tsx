import { useMemo, useState } from "react";
import { ChevronRight, Filter, Search, Wrench } from "lucide-react";
import ExploitabilityBadge from "./ExploitabilityBadge";
import type { ExploitabilityAssessment, Pillar, Severity, UnifiedFinding } from "../types/contracts";
import { PILLAR_STYLES, SEVERITY_ORDER, SEVERITY_STYLES } from "../types/contracts";

interface Props {
  findings: UnifiedFinding[];
  onSelect: (finding: UnifiedFinding) => void;
  selectedId?: string | null;
  /** When an agent run is active, show its exploitability verdicts. */
  assessments?: Record<string, ExploitabilityAssessment>;
}

export default function FindingsTable({ findings, onSelect, selectedId, assessments }: Props) {
  const showExploitability = Boolean(assessments && Object.keys(assessments).length > 0);
  const [query, setQuery] = useState("");
  const [severities, setSeverities] = useState<Set<Severity>>(new Set());
  const [onlyPatched, setOnlyPatched] = useState(false);
  const [pillar, setPillar] = useState<Pillar | "all">("all");

  const pillarCounts = {
    protect: findings.filter((f) => f.pillar === "protect").length,
    verify: findings.filter((f) => f.pillar === "verify").length,
  };

  const toggleSeverity = (severity: Severity) => {
    setSeverities((current) => {
      const next = new Set(current);
      if (next.has(severity)) next.delete(severity);
      else next.add(severity);
      return next;
    });
  };

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (pillar !== "all" && finding.pillar !== pillar) return false;
      if (severities.size > 0 && !severities.has(finding.severity)) return false;
      if (onlyPatched && !finding.patch_proposal) return false;
      if (!needle) return true;
      const haystack = [
        finding.title,
        finding.category,
        finding.source,
        finding.evidence.file_path,
        finding.evidence.cwe_id ?? "",
        finding.evidence.rule_id,
        finding.description,
        finding.pillar,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [findings, query, severities, onlyPatched, pillar]);

  return (
    <section className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted" />
          <input
            className="input pl-9"
            placeholder="Search title, file, CWE, rule…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label="Search findings"
          />
        </div>

        <div
          role="group"
          aria-label="Filter by pillar"
          className="flex items-center gap-0.5 rounded-full border border-line bg-surface-alt p-0.5"
        >
          {(["all", "protect", "verify"] as const).map((key) => {
            const active = pillar === key;
            const count = key === "all" ? findings.length : pillarCounts[key];
            return (
              <button
                key={key}
                type="button"
                onClick={() => setPillar(key)}
                aria-pressed={active}
                title={key === "all" ? "Both pillars" : `${count} ${key} findings`}
                className={`rounded-full px-2.5 py-1 text-[11px] font-bold uppercase tracking-[0.08em] transition ${
                  active
                    ? key === "verify"
                      ? "bg-[#F58220] text-[#0B2559]"
                      : "bg-navy text-white"
                    : "text-muted hover:text-heading"
                }`}
              >
                {key === "all" ? "All" : PILLAR_STYLES[key].label} {count}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Filter className="h-4 w-4 text-muted" />
          {SEVERITY_ORDER.map((severity) => {
            const active = severities.size === 0 || severities.has(severity);
            const pressed = severities.has(severity);
            const count = findings.filter((f) => f.severity === severity).length;
            return (
              <button
                key={severity}
                type="button"
                onClick={() => toggleSeverity(severity)}
                aria-pressed={pressed}
                className={`badge transition ${SEVERITY_STYLES[severity].badge} ${
                  active ? "opacity-100" : "opacity-35"
                } ${pressed ? "ring-2 ring-flame/60 ring-offset-1 ring-offset-surface" : ""}`}
                title={`${count} ${severity} findings`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLES[severity].dot}`} />
                {severity} {count}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={() => setOnlyPatched((value) => !value)}
          aria-pressed={onlyPatched}
          className={`badge px-2 py-1 transition ${
            onlyPatched
              ? "border-[#F58220] bg-[#FFF7ED] text-[#C2410C]"
              : "border-line bg-slate-50 text-slate-500 dark:bg-slate-500/10 dark:text-slate-400"
          }`}
          title="Only show findings that already have a patch proposal"
        >
          <Wrench className="h-3 w-3" />
          Patchable
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead>
            <tr className="bg-head-bg text-left">
              {[
                "Severity",
                "Conf",
                "Source",
                ...(showExploitability ? ["Exploitability"] : []),
                "Finding",
                "Location",
                "CWE",
              ].map((heading) => (
                <th
                  key={heading}
                  className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-heading"
                >
                  {heading}
                </th>
              ))}
              <th className="px-2 py-2.5" />
            </tr>
          </thead>
          <tbody>
            {visible.map((finding) => {
              const active = finding.finding_id === selectedId;
              return (
                <tr
                  key={finding.finding_id}
                  onClick={() => onSelect(finding)}
                  tabIndex={0}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onSelect(finding);
                    }
                  }}
                  className={`cursor-pointer border-t border-line transition hover:bg-row-hover focus:bg-row-hover focus:outline-none ${
                    active ? "bg-warn-tint" : "bg-surface"
                  }`}
                >
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <span className={`badge ${SEVERITY_STYLES[finding.severity].badge}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLES[finding.severity].dot}`} />
                      {finding.severity}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-body">
                    {finding.confidence}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <span className={`badge px-1.5 py-0 ${PILLAR_STYLES[finding.pillar].badge}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${PILLAR_STYLES[finding.pillar].dot}`} />
                      {finding.pillar}
                    </span>
                    <span className="mt-0.5 block font-mono text-[11px] text-info-fg">{finding.source}</span>
                  </td>
                  {showExploitability && (
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <ExploitabilityBadge assessment={assessments?.[finding.finding_id]} showScore />
                    </td>
                  )}
                  <td className="px-3 py-2.5">
                    <p className="font-semibold text-heading">{finding.title}</p>
                    <p className="mt-0.5 line-clamp-1 text-[11px] text-muted">{finding.description}</p>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[12.5px] text-body">
                    {finding.evidence.file_path}
                    <span className="text-muted">:</span>
                    {finding.evidence.start_line}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] font-semibold text-heading">
                    {finding.evidence.cwe_id ?? "—"}
                  </td>
                  <td className="px-2 py-2.5 text-right text-muted">
                    <div className="flex items-center justify-end gap-1">
                      {finding.patch_proposal && (
                        <span
                          className="rounded border border-warn-border bg-warn-tint px-1.5 py-0.5 text-[11px] font-bold uppercase text-warn-fg"
                          title={`patch ${finding.patch_proposal.status}`}
                        >
                          {finding.patch_proposal.status}
                        </span>
                      )}
                      <ChevronRight className="h-4 w-4" />
                    </div>
                  </td>
                </tr>
              );
            })}
            {visible.length === 0 && (
              <tr className="bg-surface">
                <td colSpan={showExploitability ? 8 : 7} className="px-4 py-10 text-center text-sm text-muted">
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <footer className="flex items-center justify-between border-t border-line bg-surface px-3 py-2 text-[11px] text-muted">
        <span>
          showing <span className="font-semibold text-heading">{visible.length}</span> of {findings.length} findings
        </span>
        <span className="font-mono uppercase tracking-wider">severity ≠ confidence</span>
      </footer>
    </section>
  );
}
