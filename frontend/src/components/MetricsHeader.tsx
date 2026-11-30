import { Activity, Cpu, FileCode2, Gauge, ShieldAlert, Timer } from "lucide-react";
import type { ScanReport } from "../types/contracts";
import { SEVERITY_STYLES } from "../types/contracts";

function Metric({
  icon,
  label,
  value,
  hint,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
        {icon}
        <span className="label">{label}</span>
      </div>
      <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500 dark:text-slate-500">{hint}</p>}
    </div>
  );
}

export default function MetricsHeader({ report }: { report: ScanReport }) {
  const { metrics, findings } = report;
  const critical = findings.filter((f) => f.severity === "critical").length;
  const high = findings.filter((f) => f.severity === "high").length;

  return (
    <section aria-label="Scan metrics" className="grid grid-cols-2 gap-3 lg:grid-cols-5">
      <Metric
        icon={<ShieldAlert className="h-4 w-4" />}
        label="Findings"
        value={String(findings.length)}
        hint={`${metrics.scanners_used.length} deterministic scanners`}
      />
      <div className="card p-4">
        <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
          <span className={`h-2 w-2 rounded-full ${SEVERITY_STYLES.critical.dot}`} />
          <span className="label">Critical / High</span>
        </div>
        <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
          <span className={critical > 0 ? "text-red-500" : ""}>{critical}</span>
          <span className="mx-1 text-slate-400">/</span>
          <span className={high > 0 ? "text-orange-500" : ""}>{high}</span>
        </p>
        <p className="mt-1 text-xs text-slate-500">severity is independent of confidence</p>
      </div>
      <Metric
        icon={<Timer className="h-4 w-4" />}
        label="Duration"
        value={`${metrics.duration_seconds.toFixed(2)}s`}
        hint="wall clock"
      />
      <Metric
        icon={<Cpu className="h-4 w-4" />}
        label="Peak RSS"
        value={`${metrics.peak_rss_mb.toFixed(0)} MB`}
        hint="sampled process memory"
      />
      <Metric
        icon={<FileCode2 className="h-4 w-4" />}
        label="Files / LOC"
        value={`${metrics.files_scanned} / ${metrics.lines_scanned.toLocaleString()}`}
        hint={metrics.ai_requests_made > 0 ? `${metrics.ai_requests_made} AI request(s)` : "no AI requests"}
      />
      <div className="col-span-2 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-500 lg:col-span-5">
        <Gauge className="h-3.5 w-3.5" />
        <span className="font-mono">{report.target_path}</span>
        <span className="text-slate-400">·</span>
        <span className="font-mono">{report.scan_id.slice(0, 8)}</span>
        <span className="text-slate-400">·</span>
        <span className="inline-flex items-center gap-1">
          <Activity className="h-3.5 w-3.5" />
          {report.status}
        </span>
      </div>
    </section>
  );
}
