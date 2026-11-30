import { useMemo, useState } from "react";
import { ChevronRight, Filter, Search, Wrench } from "lucide-react";
import type { Severity, UnifiedFinding } from "../types/contracts";
import { SEVERITY_ORDER, SEVERITY_STYLES } from "../types/contracts";

interface Props {
  findings: UnifiedFinding[];
  onSelect: (finding: UnifiedFinding) => void;
  selectedId?: string | null;
}

export default function FindingsTable({ findings, onSelect, selectedId }: Props) {
  const [query, setQuery] = useState("");
  const [severities, setSeverities] = useState<Set<Severity>>(new Set());
  const [onlyPatched, setOnlyPatched] = useState(false);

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
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [findings, query, severities, onlyPatched]);

  return (
    <section className="card overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 p-3 dark:border-slate-800">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            className="input pl-9"
            placeholder="Search title, file, CWE, rule…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label="Search findings"
          />
        </div>

        <div className="flex items-center gap-1.5">
          <Filter className="h-4 w-4 text-slate-400" />
          {SEVERITY_ORDER.map((severity) => {
            const active = severities.size === 0 || severities.has(severity);
            const count = findings.filter((f) => f.severity === severity).length;
            return (
              <button
                key={severity}
                type="button"
                onClick={() => toggleSeverity(severity)}
                aria-pressed={severities.has(severity)}
                className={`badge transition ${SEVERITY_STYLES[severity].badge} ${
                  active ? "opacity-100" : "opacity-35"
                }`}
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
          className={`badge px-2 py-1 ${
            onlyPatched
              ? "bg-cyan-500/15 text-cyan-600 ring-cyan-500/30 dark:text-cyan-300"
              : "bg-slate-500/10 text-slate-500 ring-slate-500/20"
          }`}
          title="Only show findings that already have a patch proposal"
        >
          <Wrench className="h-3 w-3" /> patchable
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full text-sm">
          <thead>
            <tr className="text-left text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <th className="px-3 py-2 font-semibold">Severity</th>
              <th className="px-3 py-2 font-semibold">Conf</th>
              <th className="px-3 py-2 font-semibold">Source</th>
              <th className="px-3 py-2 font-semibold">Finding</th>
              <th className="px-3 py-2 font-semibold">Location</th>
              <th className="px-3 py-2 font-semibold">CWE</th>
              <th className="px-3 py-2" />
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
                  className={`cursor-pointer border-t border-slate-100 transition hover:bg-slate-50 dark:border-slate-800/70 dark:hover:bg-ink-850 ${
                    active ? "bg-cyan-50/60 dark:bg-cyan-500/5" : ""
                  }`}
                >
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <span className={`badge ${SEVERITY_STYLES[finding.severity].badge}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLES[finding.severity].dot}`} />
                      {finding.severity}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    {finding.confidence}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-slate-600 dark:text-slate-300">
                    {finding.source}
                  </td>
                  <td className="px-3 py-2.5">
                    <p className="font-medium text-slate-900 dark:text-slate-100">{finding.title}</p>
                    <p className="mt-0.5 line-clamp-1 text-xs text-slate-500 dark:text-slate-500">
                      {finding.description}
                    </p>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-slate-600 dark:text-slate-300">
                    {finding.evidence.file_path}
                    <span className="text-slate-400">:</span>
                    {finding.evidence.start_line}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-slate-500">
                    {finding.evidence.cwe_id ?? "—"}
                  </td>
                  <td className="px-2 py-2.5 text-right text-slate-400">
                    <div className="flex items-center justify-end gap-1">
                      {finding.patch_proposal && (
                        <span
                          className="rounded bg-cyan-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyan-600 dark:text-cyan-300"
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
              <tr>
                <td colSpan={7} className="px-4 py-10 text-center text-sm text-slate-500">
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <footer className="border-t border-slate-200 px-3 py-2 text-[11px] text-slate-500 dark:border-slate-800">
        showing {visible.length} of {findings.length} findings
      </footer>
    </section>
  );
}
