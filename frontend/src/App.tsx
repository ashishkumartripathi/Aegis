import { useCallback, useEffect, useState } from "react";
import { Download, FileJson, Moon, ShieldCheck, Sun, Terminal } from "lucide-react";
import { ApiError, api } from "./api/client";
import FindingsTable from "./components/FindingsTable";
import FindingDetailModal from "./components/FindingDetailModal";
import MetricsHeader from "./components/MetricsHeader";
import ScanForm from "./components/ScanForm";
import ScanHistory from "./components/ScanHistory";
import SeverityCharts from "./components/SeverityCharts";
import { THEME_STORAGE_KEY, type Theme } from "./theme/palette";
import type { ScanReport, ScanRequest, ScanSummary, UnifiedFinding } from "./types/contracts";

/** Light (Blue–White–Orange) is the default; the toggle stays functional. */
function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    const stored = localStorage.getItem(THEME_STORAGE_KEY);
    return stored === "dark" ? "dark" : "light";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    localStorage.setItem(THEME_STORAGE_KEY, theme);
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
      setError(caught instanceof ApiError ? caught.message : "Scan failed");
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

  return (
    <div className="app-canvas text-body">
      <div className="h-[3px] w-full bg-top-accent" />

      <header className="sticky top-0 z-20 border-b border-line bg-surface">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="relative grid h-10 w-10 place-items-center rounded-xl bg-navy shadow-pill ring-1 ring-inset ring-white/10">
              <ShieldCheck className="h-5 w-5 text-white" strokeWidth={2.2} />
              <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-flame ring-2 ring-surface" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-heading">
                CodeGuard<span className="text-flame"> AI</span>
              </h1>
              <p className="text-[11px] font-medium uppercase tracking-[0.16em] text-muted">
                Python security intelligence
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="pill-navy">
              <span className="h-1.5 w-1.5 rounded-full bg-info" />
              Deterministic authority
            </span>
            {report && (
              <>
                <a className="btn-ghost" href={api.exportUrl(report.scan_id, "json")} download>
                  <FileJson className="h-4 w-4 text-accent" /> JSON
                </a>
                <a className="btn-ghost" href={api.exportUrl(report.scan_id, "html")} download>
                  <Download className="h-4 w-4 text-accent" /> HTML
                </a>
              </>
            )}
            <button
              type="button"
              className="btn-ghost px-2 py-2"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] px-4 py-6 lg:px-8">
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_330px]">
          <div className="space-y-4">
            <ScanForm onScan={runScan} busy={busy} progress={progress} />

            {error && (
              <div
                role="alert"
                className="rounded-xl border border-red-300 bg-red-50 p-3 text-sm text-red-700
                           dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300"
              >
                {error}
              </div>
            )}

            {!report ? (
              <div className="card p-10 text-center">
                <div className="mx-auto mb-3 grid h-12 w-12 place-items-center rounded-xl bg-accent-soft">
                  <Terminal className="h-6 w-6 text-accent" />
                </div>
                <h2 className="text-base font-bold text-heading">Point CodeGuard at a local repository</h2>
                <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-muted">
                  The engine discovers Python files, runs Bandit, the built-in secret scanner, pip-audit and custom
                  AST rules, then correlates everything into explainable findings. Nothing leaves your machine in
                  offline mode.
                </p>
                <pre className="mx-auto mt-4 w-fit rounded-lg border border-line bg-code-bg px-4 py-2 text-left font-mono text-[11px] text-body">
                  codeguard scan ./my-service --fail-on high
                </pre>
              </div>
            ) : (
              <>
                <MetricsHeader report={report} />
                <SeverityCharts report={report} theme={theme} />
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
              <ol className="space-y-2.5 text-xs leading-relaxed text-body">
                <li className="border-l-2 border-navy pl-2.5">
                  <strong className="text-heading">1. Detect deterministically.</strong> Bandit, the built-in
                  regex/entropy secret scanner, pip-audit and AST rules produce every finding.
                </li>
                <li className="border-l-2 border-sky pl-2.5">
                  <strong className="text-heading">2. Explain without a model.</strong> Severity and confidence are
                  separate; guidance is templated and reproducible.
                </li>
                <li className="border-l-2 border-flame pl-2.5">
                  <strong className="text-heading">3. Patch under supervision.</strong> LibCST proposals are diffed,
                  sandbox-validated and only then written with your approval.
                </li>
              </ol>
              <p className="mt-3 border-t border-line pt-2.5 text-[11px] leading-relaxed text-muted">
                AI investigation is optional and can never create a finding, change severity, or authorise a patch.
              </p>
            </div>
          </aside>
        </div>
      </main>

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
