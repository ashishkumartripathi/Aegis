import { useMemo } from "react";
import {
  Bar,
  BarChart,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { Confidence, ScanReport, Severity } from "../types/contracts";
import { SEVERITY_ORDER, SEVERITY_STYLES } from "../types/contracts";

const CONFIDENCE_COLORS: Record<Confidence, string> = {
  high: "#22d3ee",
  medium: "#818cf8",
  low: "#64748b",
};

const SOURCE_COLORS: Record<string, string> = {
  "custom-ast": "#22d3ee",
  bandit: "#a78bfa",
  gitleaks: "#f472b6",
  "pip-audit": "#fbbf24",
};

export default function SeverityCharts({ report }: { report: ScanReport }) {
  const severityData = useMemo(
    () =>
      SEVERITY_ORDER.map((severity) => ({
        severity: SEVERITY_STYLES[severity].label,
        high: report.findings.filter((f) => f.severity === severity && f.confidence === "high").length,
        medium: report.findings.filter((f) => f.severity === severity && f.confidence === "medium").length,
        low: report.findings.filter((f) => f.severity === severity && f.confidence === "low").length,
      })).filter((row) => row.high + row.medium + row.low > 0),
    [report.findings],
  );

  const sourceData = useMemo(() => {
    const counts = new Map<string, number>();
    report.findings.forEach((finding) => counts.set(finding.source, (counts.get(finding.source) ?? 0) + 1));
    return Array.from(counts, ([name, value]) => ({ name, value }));
  }, [report.findings]);

  const tooltipStyle = {
    background: "#0b1120",
    border: "1px solid #1e293b",
    borderRadius: 8,
    color: "#e2e8f0",
    fontSize: 12,
  } as const;

  return (
    <section className="grid gap-3 lg:grid-cols-[1.55fr_1fr]">
      <div className="card p-4">
        <header className="mb-1 flex items-baseline justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Severity × confidence</h3>
          <span className="text-[11px] uppercase tracking-wider text-slate-500">volume by class</span>
        </header>
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
              <XAxis dataKey="severity" tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(148,163,184,0.08)" }} />
              <Legend wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} />
              <Bar dataKey="high" name="high confidence" stackId="a" fill={CONFIDENCE_COLORS.high} radius={[0, 0, 0, 0]} />
              <Bar dataKey="medium" name="medium" stackId="a" fill={CONFIDENCE_COLORS.medium} />
              <Bar dataKey="low" name="low" stackId="a" fill={CONFIDENCE_COLORS.low} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="card p-4">
        <header className="mb-1 flex items-baseline justify-between">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Scanner source</h3>
          <span className="text-[11px] uppercase tracking-wider text-slate-500">attribution</span>
        </header>
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={sourceData}
                dataKey="value"
                nameKey="name"
                innerRadius={48}
                outerRadius={78}
                paddingAngle={3}
                stroke="none"
              >
                {sourceData.map((entry) => (
                  <Cell key={entry.name} fill={SOURCE_COLORS[entry.name] ?? "#64748b"} />
                ))}
              </Pie>
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}
