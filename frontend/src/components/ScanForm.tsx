import { useState } from "react";
import { FolderSearch, Loader2, ShieldCheck, ShieldOff, Sparkles } from "lucide-react";
import type { ScanRequest } from "../types/contracts";

interface Props {
  onScan: (payload: ScanRequest) => Promise<void>;
  busy: boolean;
  progress: string | null;
}

export default function ScanForm({ onScan, busy, progress }: Props) {
  const [path, setPath] = useState("");
  const [offlineOnly, setOfflineOnly] = useState(true);
  const [enableAi, setEnableAi] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!path.trim() || busy) return;
    await onScan({
      target_path: path.trim(),
      offline_only: offlineOnly,
      enable_ai: enableAi && !offlineOnly,
      external_ai_consent: false,
    });
  };

  return (
    <form onSubmit={submit} className="card animate-fade-up p-5">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
        <div className="flex-1">
          <label htmlFor="target" className="label mb-2 block">
            Local repository path
          </label>
          <div className="relative">
            <FolderSearch className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              id="target"
              className="input pl-9"
              placeholder="/home/you/projects/my-service"
              value={path}
              onChange={(event) => setPath(event.target.value)}
              spellCheck={false}
              autoComplete="off"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setOfflineOnly((value) => !value)}
            aria-pressed={offlineOnly}
            className={`badge px-3 py-1.5 ${
              offlineOnly
                ? "bg-emerald-500/15 text-emerald-600 ring-emerald-500/30 dark:text-emerald-400"
                : "bg-slate-500/15 text-slate-600 ring-slate-500/30 dark:text-slate-300"
            }`}
            title="Offline mode makes zero network calls: no AI, no advisory lookups."
          >
            {offlineOnly ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldOff className="h-3.5 w-3.5" />}
            {offlineOnly ? "Offline only" : "Network allowed"}
          </button>

          <button
            type="button"
            onClick={() => setEnableAi((value) => !value)}
            aria-pressed={enableAi}
            disabled={offlineOnly}
            className={`badge px-3 py-1.5 disabled:cursor-not-allowed disabled:opacity-40 ${
              enableAi && !offlineOnly
                ? "bg-violet-500/15 text-violet-600 ring-violet-500/30 dark:text-violet-300"
                : "bg-slate-500/10 text-slate-500 ring-slate-500/20 dark:text-slate-400"
            }`}
            title={offlineOnly ? "AI is blocked while offline-only is on" : "Investigate top findings with a local model"}
          >
            <Sparkles className="h-3.5 w-3.5" />
            AI investigation
          </button>

          <button type="submit" className="btn-primary" disabled={busy || !path.trim()}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            {busy ? "Scanning" : "Run scan"}
          </button>
        </div>
      </div>

      {progress && (
        <p className="mt-3 font-mono text-xs text-cyan-600 dark:text-cyan-400" role="status">
          {progress}
        </p>
      )}
    </form>
  );
}
