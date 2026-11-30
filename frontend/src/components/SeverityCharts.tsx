import { useMemo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CHART_PALETTES, type Theme } from "../theme/palette";
import type { ScanReport } from "../types/contracts";
import { SEVERITY_ORDER, SEVERITY_STYLES } from "../types/contracts";

export default function SeverityCharts({ report, theme }: { report: ScanReport; theme: Theme }) {
  const palette = CHART_PALETTES[theme];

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
    background: palette.tooltipBg,
    border: `1px solid ${palette.tooltipBorder}`,
    borderRadius: 8,
    color: palette.tooltipText,
    fontSize: 12,
    boxShadow: "0 6px 20px -8px rgba(11, 37, 89, 0.28)",
  } as const;

  const legendStyle = { fontSize: 11, color: palette.axis } as const;

  return (
    <section className="grid gap-3 lg:grid-cols-[1.55fr_1fr]">
      <div className="card p-4">
        <header className="mb-1 flex items-baseline justify-between gap-2">
          <h3 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Severity × confidence</h3>
          <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-muted">volume by class</span>
        </header>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityData} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
              <CartesianGrid stroke={palette.grid} strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="severity"
                tick={{ fill: palette.axis, fontSize: 11, fontWeight: 600 }}
                axisLine={{ stroke: palette.grid }}
                tickLine={false}
              />
              <YAxis
                allowDecimals={false}
                tick={{ fill: palette.axis, fontSize: 11 }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(43, 149, 214, 0.08)" }} />
              <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
              <Bar dataKey="high" name="high confidence" stackId="a" fill={palette.confidence.high} />
              <Bar dataKey="medium" name="medium confidence" stackId="a" fill={palette.confidence.medium} />
              <Bar dataKey="low" name="low confidence" stackId="a" fill={palette.confidence.low} radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="card p-4">
        <header className="mb-1 flex items-baseline justify-between gap-2">
          <h3 className="font-display text-sm font-bold tracking-[-0.02em] text-heading">Scanner source</h3>
          <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-muted">attribution</span>
        </header>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={sourceData}
                dataKey="value"
                nameKey="name"
                innerRadius={50}
                outerRadius={80}
                paddingAngle={3}
                stroke={palette.tooltipBg}
                strokeWidth={2}
              >
                {sourceData.map((entry) => (
                  <Cell key={entry.name} fill={palette.source[entry.name] ?? palette.axis} />
                ))}
              </Pie>
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}
