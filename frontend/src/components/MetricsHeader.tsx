import { Activity, Cpu, FileCode2, Gauge, ShieldAlert, ShieldCheck, Timer } from "lucide-react";
import type { ScanReport } from "../types/contracts";

type Accent = "navy" | "sky" | "orange";

const ACCENT_BAR: Record<Accent, string> = {
  navy: "border-l-navy",
  sky: "border-l-sky",
  orange: "border-l-flame",
};

const ACCENT_TEXT: Record<Accent, string> = {
  navy: "text-heading",
  sky: "text-sky",
  orange: "text-flame",
};

function MetricCard({
  icon,
  label,
  value,
  hint,
  accent = "navy",
  valueClass,
}: {
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
  hint?: string;
  accent?: Accent;
  valueClass?: string;
}) {
  return (
    <div className={`card border-l-[3px] p-4 ${ACCENT_BAR[accent]}`}>
      <div className="flex items-center gap-2 text-muted">
        <span className={ACCENT_TEXT[accent]}>{icon}</span>
        <span className="label">{label}</span>
      </div>
      <p
        className={`mt-2 font-mono text-2xl font-bold tracking-tight ${valueClass ?? ACCENT_TEXT[accent]}`}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-[11px] text-muted">{hint}</p>}
    </div>
  );
}

export default function MetricsHeader({ report }: { report: ScanReport }) {
  const { metrics, findings } = report;
  const critical = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;
  const protect = findings.filter((f) => f.pillar === "protect").length;
  const verify = findings.filter((f) => f.pillar === "verify").length;

  return (
    <section aria-label="Scan metrics" className="grid grid-cols-2 gap-3 lg:grid-cols-6">
      <MetricCard
        icon={<ShieldAlert className="h-4 w-4" />}
        label="Findings"
        value={String(findings.length).padStart(2, "0")}
        hint={`${metrics.scanners_used.length} deterministic scanners`}
        accent="navy"
      />
      <MetricCard
        icon={<ShieldCheck className="h-4 w-4" />}
        label="Protect / Verify"
        value={
          <>
            <span className="text-sky">{protect}</span>
            <span className="mx-1 text-muted">/</span>
            <span className="text-flame">{verify}</span>
          </>
        }
        hint="security vs. symbol verification"
        accent="sky"
      />
      <MetricCard
        icon={<span className="text-[10px] font-bold text-red-600">▲</span>}
        label="Critical / High"
        value={
          <>
            <span className="text-[#DC2626]">{critical}</span>
            <span className="mx-1 text-muted">/</span>
            <span className="text-[#F58220]">{high}</span>
          </>
        }
        hint="severity independent of confidence"
        accent="orange"
      />
      <MetricCard
        icon={<Timer className="h-4 w-4" />}
        label="Duration"
        value={`${metrics.duration_seconds.toFixed(2)}s`}
        hint="wall clock"
        accent="sky"
      />
      <MetricCard
        icon={<Cpu className="h-4 w-4" />}
        label="Peak RSS"
        value={`${metrics.peak_rss_mb.toFixed(0)} MB`}
        hint="sampled process memory"
        accent="navy"
      />
      <MetricCard
        icon={<FileCode2 className="h-4 w-4" />}
        label="Files / LOC"
        value={
          <>
            {metrics.files_scanned}
            <span className="mx-1 text-slate-400">/</span>
            {metrics.lines_scanned.toLocaleString()}
          </>
        }
        hint={metrics.ai_requests_made > 0 ? `${metrics.ai_requests_made} AI request(s)` : "no AI requests"}
        accent="navy"
      />

      <div className="col-span-2 flex flex-wrap items-center gap-2 text-[11px] text-muted lg:col-span-6">
        <Gauge className="h-3.5 w-3.5 text-sky" />
        <span className="font-mono text-body">{report.target_path}</span>
        <span className="text-line">·</span>
        <span className="font-mono">scan {report.scan_id.slice(0, 8)}</span>
        <span className="text-line">·</span>
        <span className="inline-flex items-center gap-1 text-info-fg">
          <Activity className="h-3.5 w-3.5" />
          {report.status}
        </span>
      </div>
    </section>
  );
}
