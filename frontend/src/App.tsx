import { useCallback, useEffect, useMemo, useState } from "react";
import { Download, FileJson, Moon, ShieldCheck, Sun, Terminal } from "lucide-react";
import { ApiError, api } from "./api/client";
import FindingsTable from "./components/FindingsTable";
import FindingDetailModal from "./components/FindingDetailModal";
import MetricsHeader from "./components/MetricsHeader";
import ScanForm from "./components/ScanForm";
import ScanHistory from "./components/ScanHistory";
import SeverityCharts from "./components/SeverityCharts";
import type { ScanReport, ScanRequest, ScanSummary, UnifiedFinding } from "./types/contracts";

type Theme = "dark" | "light";

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = localStorage.getItem("codeguard-theme");
    return stored === "light" ? "light" : "dark";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    localStorage.setItem("codeguard-theme", theme);
  }, [theme]);

  return [theme, () => setTheme((current) => (current === "dark" ? "light" : "dark"))];
}

export default function App() {
  const [theme, toggleTheme] = useTheme();
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selected, setSelected] = useState<UnifiedFinding | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshHistory = useCallback(async () => {
    try {
      setScans(await api.listScans(30));
    } catch {
      /* history is optional chrome; the scan itself is the primary path */
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
  }, [refreshHistory]);

  const runScan = async (payload: ScanRequest) => {
    setBusy(true);
    setError(null);
    setSelected(null);
    setProgress(
      payload.offline_only
        ? "Running deterministic scanners offline (no network, no AI)…"
        : "Running deterministic scanners…",
    );
    try {
      const result = await api.createScan(payload);
      setReport(result);
      setProgress(
        `Completed in ${result.metrics.duration_seconds.toFixed(2)}s · ` +
          `${result.findings.length} findings · ${result.metrics.scanners_used.join(", ") || "no scanners"}`,
      );
      await refreshHistory();
    } catch (caught) {
      const message = caught instanceof ApiError ? caught.message : "Scan failed";
      setError(message);
      setProgress(null);
    } finally {
      setBusy(false);
    }
  };

  const openScan = async (scanId: string) => {
    setBusy(true);
    setError(null);
    try {
      const loaded = await api.getScan(scanId);
      setReport(loaded);
      setSelected(null);
      setProgress(`Loaded scan ${scanId.slice(0, 8)} from SQLite`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not load scan");
    } finally {
      setBusy(false);
    }
  };

  const deleteScan = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
      if (report?.scan_id === scanId) {
        setReport(null);
        setSelected(null);
      }
      await refreshHistory();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not delete scan");
    }
  };

  const updateFinding = (updated: UnifiedFinding) => {
    setSelected(updated);
    setReport((current) => {
      if (!current) return current;
      return {
        ...current,
        findings: current.findings.map((finding) =>
          finding.finding_id === updated.finding_id ? updated : finding,
        ),
      };
    });
    void refreshHistory();
  };

  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    report?.findings.forEach((finding) => {
      counts[finding.severity] += 1;
    });
    return counts;
  }, [report]);

  return (
    <div className="min-h-full bg-slate-50 text-slate-900 dark:bg-ink-950 dark:text-slate-100">
      <div className="mx-auto max-w-[1400px] px-4 py-6 lg:px-8">
        <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="grid h-10 w-10 place-items-center rounded-xl bg-cyan-500/15 ring-1 ring-inset ring-cyan-500/30">
              <ShieldCheck className="h-5 w-5 text-cyan-500" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight">CodeGuard AI</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Deterministic Python security intelligence · local-first · explainable
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="badge bg-emerald-500/10 text-emerald-600 ring-emerald-500/20 dark:text-emerald-400">
              deterministic authority
            </span>
            {report && (
              <>
                <a className="btn-ghost" href={api.exportUrl(report.scan_id, "json")} download>
                  <FileJson className="h-4 w-4" /> JSON
                </a>
                <a className="btn-ghost" href={api.exportUrl(report.scan_id, "html")} download>
                  <Download className="h-4 w-4" /> HTML
                </a>
              </>
            )}
            <button type="button" className="btn-ghost px-2 py-2" onClick={toggleTheme} aria-label="Toggle theme">
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
          <div className="space-y-4">
            <ScanForm onScan={runScan} busy={busy} progress={progress} />

            {error && (
              <div className="card border-red-300 p-3 text-sm text-red-600 dark:border-red-500/40 dark:text-red-400">
                {error}
              </div>
            )}

            {!report ? (
              <div className="card p-10 text-center">
                <Terminal className="mx-auto mb-3 h-8 w-8 text-slate-400" />
                <h2 className="text-sm font-semibold">Point CodeGuard at a local repository</h2>
                <p className="mx-auto mt-1 max-w-md text-xs text-slate-500">
                  The engine discovers Python files, runs Bandit, the built-in secret scanner, pip-audit and custom
                  AST rules, then correlates everything into explainable findings. Nothing leaves your machine in
                  offline mode.
                </p>
                <pre className="mx-auto mt-4 w-fit rounded-lg bg-ink-950 px-4 py-2 text-left font-mono text-[11px] text-slate-300">
                  codeguard scan ./my-service --fail-on high
                </pre>
              </div>
            ) : (
              <>
                <MetricsHeader report={report} />
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                    {severityCounts.critical} critical
                  </span>
                  <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                    {severityCounts.high} high
                  </span>
                  <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                    {severityCounts.medium} medium
                  </span>
                  <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                    {severityCounts.low} low
                  </span>
                  <span className="badge bg-slate-500/10 text-slate-600 ring-slate-500/20 dark:text-slate-300">
                    {severityCounts.info} info
                  </span>
                </div>
                <SeverityCharts report={report} />
                <FindingsTable
                  findings={report.findings}
                  onSelect={setSelected}
                  selectedId={selected?.finding_id ?? null}
                />
              </>
            )}
          </div>

          <aside className="space-y-4">
            <ScanHistory
              scans={scans}
              activeScanId={report?.scan_id ?? null}
              busy={busy}
              onOpen={openScan}
              onRefresh={refreshHistory}
              onDelete={deleteScan}
            />
            <div className="card p-4">
              <h3 className="label mb-2">How this works</h3>
              <ol className="space-y-2 text-xs text-slate-600 dark:text-slate-400">
                <li>
                  <strong className="text-slate-800 dark:text-slate-200">1. Detect deterministically.</strong> Bandit,
                  the built-in regex/entropy secret scanner, pip-audit and AST rules produce every finding.
                </li>
                <li>
                  <strong className="text-slate-800 dark:text-slate-200">2. Explain without a model.</strong> Severity
                  and confidence are separate; guidance is templated and reproducible.
                </li>
                <li>
                  <strong className="text-slate-800 dark:text-slate-200">3. Patch under supervision.</strong> LibCST
                  proposals are diffed, sandbox-validated and only then written with your approval.
                </li>
              </ol>
              <p className="mt-3 border-t border-slate-200 pt-2 text-[11px] text-slate-500 dark:border-slate-800">
                AI investigation is optional and can never create a finding, change severity, or authorise a patch.
              </p>
            </div>
          </aside>
        </div>
      </div>

      {selected && (
        <FindingDetailModal
          finding={selected}
          onClose={() => setSelected(null)}
          onFindingChange={updateFinding}
        />
      )}
    </div>
  );
}
