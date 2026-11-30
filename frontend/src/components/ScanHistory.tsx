import { History, RefreshCw, Trash2 } from "lucide-react";
import type { ScanSummary } from "../types/contracts";

interface Props {
  scans: ScanSummary[];
  activeScanId: string | null;
  busy: boolean;
  onOpen: (scanId: string) => void;
  onRefresh: () => void;
  onDelete: (scanId: string) => void;
}

export default function ScanHistory({ scans, activeScanId, busy, onOpen, onRefresh, onDelete }: Props) {
  return (
    <section className="card animate-fade-up p-4">
      <header className="mb-3 flex items-center justify-between">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
          <History className="h-4 w-4 text-cyan-500" /> Scan history
        </h3>
        <button
          type="button"
          onClick={onRefresh}
          className="btn-ghost px-2 py-1 text-xs"
          disabled={busy}
          aria-label="Refresh scan history"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
        </button>
      </header>

      {scans.length === 0 ? (
        <p className="py-6 text-center text-xs text-slate-500">
          No stored scans yet. Every scan is persisted in SQLite, so history survives restarts.
        </p>
      ) : (
        <ul className="max-h-[420px] space-y-1.5 overflow-y-auto pr-1">
          {scans.map((scan) => {
            const active = scan.scan_id === activeScanId;
            return (
              <li key={scan.scan_id}>
                <div
                  className={`group flex items-start gap-2 rounded-lg border p-2 transition ${
                    active
                      ? "border-cyan-500/40 bg-cyan-50/50 dark:bg-cyan-500/5"
                      : "border-transparent hover:border-slate-200 hover:bg-slate-50 dark:hover:border-slate-700 dark:hover:bg-ink-850"
                  }`}
                >
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => onOpen(scan.scan_id)}>
                    <p className="truncate font-mono text-xs text-slate-700 dark:text-slate-300">{scan.target_path}</p>
                    <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                      <span className="font-mono">{scan.scan_id.slice(0, 8)}</span>
                      <span>·</span>
                      <span>{new Date(scan.created_at).toLocaleString()}</span>
                    </p>
                    <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="rounded bg-slate-500/10 px-1.5 py-0.5 font-semibold text-slate-600 dark:text-slate-300">
                        {scan.total_findings} findings
                      </span>
                      {scan.critical > 0 && (
                        <span className="rounded bg-red-500/15 px-1.5 py-0.5 font-semibold text-red-500">
                          {scan.critical} crit
                        </span>
                      )}
                      {scan.high > 0 && (
                        <span className="rounded bg-orange-500/15 px-1.5 py-0.5 font-semibold text-orange-500">
                          {scan.high} high
                        </span>
                      )}
                      <span className="text-slate-400">{scan.duration_seconds.toFixed(2)}s</span>
                    </p>
                  </button>
                  <button
                    type="button"
                    onClick={() => onDelete(scan.scan_id)}
                    className="rounded p-1 text-slate-400 opacity-0 transition hover:bg-red-500/10 hover:text-red-500 group-hover:opacity-100"
                    aria-label={`Delete scan ${scan.scan_id.slice(0, 8)}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
