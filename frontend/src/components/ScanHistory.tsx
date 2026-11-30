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
        <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
          <History className="h-4 w-4 text-flame" /> Scan history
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
        <p className="py-6 text-center text-xs leading-relaxed text-muted">
          No stored scans yet. Every scan is persisted in SQLite, so history survives restarts.
        </p>
      ) : (
        <ul className="max-h-[430px] space-y-1.5 overflow-y-auto pr-1">
          {scans.map((scan) => {
            const active = scan.scan_id === activeScanId;
            return (
              <li key={scan.scan_id}>
                <div
                  className={`group flex items-start gap-2 rounded-lg border p-2.5 transition ${
                    active
                      ? "border-info-border bg-info-tint"
                      : "border-line bg-surface hover:bg-row-hover"
                  }`}
                >
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => onOpen(scan.scan_id)}>
                    <p className="truncate font-mono text-[11px] text-body">{scan.target_path}</p>
                    <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                      <span className="font-mono font-bold uppercase tracking-wide text-heading">
                        {scan.scan_id.slice(0, 8)}
                      </span>
                      <span>·</span>
                      <span>{new Date(scan.created_at).toLocaleString()}</span>
                    </p>
                    <p className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="rounded border border-line bg-surface px-1.5 py-0.5 font-semibold text-heading">
                        {scan.total_findings} findings
                      </span>
                      {scan.critical > 0 && (
                        <span className="rounded border border-red-300 bg-red-50 px-1.5 py-0.5 font-semibold text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300">
                          {scan.critical} crit
                        </span>
                      )}
                      {scan.high > 0 && (
                        <span className="rounded border border-orange-300 bg-orange-50 px-1.5 py-0.5 font-semibold text-orange-700 dark:border-orange-500/40 dark:bg-orange-500/10 dark:text-orange-300">
                          {scan.high} high
                        </span>
                      )}
                      <span className="font-mono text-muted">{scan.duration_seconds.toFixed(2)}s</span>
                    </p>
                  </button>
                  <button
                    type="button"
                    onClick={() => onDelete(scan.scan_id)}
                    className="rounded p-1 text-muted opacity-0 transition hover:bg-red-50 hover:text-red-600 group-hover:opacity-100 dark:hover:bg-red-500/10"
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
