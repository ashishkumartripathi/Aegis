import { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, Loader2, ShieldCheck, X } from "lucide-react";
import { ApiError, api } from "../api/client";
import { AI_PROVIDERS } from "../types/contracts";
import type { AISettingsStatus } from "../types/contracts";

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function AiSettingsModal({ open, onClose }: Props) {
  const [status, setStatus] = useState<AISettingsStatus | null>(null);
  const [provider, setProvider] = useState("openai");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setSaved(null);
    setApiKey("");
    void (async () => {
      try {
        const current = await api.getAiSettings();
        setStatus(current);
        if (current.provider) {
          setProvider(current.provider);
          setModel(current.model ?? "");
        }
      } catch (caught) {
        setError(caught instanceof ApiError ? caught.message : "Could not load AI settings");
      }
    })();
  }, [open]);

  if (!open) return null;

  const spec = AI_PROVIDERS.find((item) => item.id === provider) ?? AI_PROVIDERS[1];

  const save = async () => {
    setBusy(true);
    setError(null);
    setSaved(null);
    try {
      const next = await api.updateAiSettings({
        provider,
        model: model.trim() || spec.model,
        api_key: apiKey.trim() ? apiKey.trim() : null,
      });
      setStatus(next);
      setApiKey("");
      setSaved(`${next.provider} · ${next.model}${next.last4 ? ` · key …${next.last4}` : ""}`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save settings");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 backdrop-blur-sm">
      <button type="button" aria-label="Close" className="absolute inset-0 cursor-default" onClick={onClose} />
      <div className="relative w-full max-w-[520px] rounded-xl border border-line bg-surface shadow-2xl">
        <header className="flex items-start justify-between border-b border-line px-4 py-3">
          <div>
            <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
              <KeyRound className="h-4 w-4 text-flame" /> AI &amp; mode settings
            </h3>
            <p className="mt-1 text-[11px] text-muted">
              Bring your own key. Stored in the OS keychain — never in SQLite or a config file.
            </p>
          </div>
          <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close settings">
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="space-y-3 px-4 py-4">
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-slate-50 px-3 py-2 dark:bg-slate-500/10">
            {status?.configured ? (
              <>
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                <span className="text-[11px] text-heading">
                  Configured: <span className="mono">{status.provider}</span> ·{" "}
                  <span className="mono">{status.model}</span>
                  {status.last4 ? (
                    <span className="ml-2 text-muted">key …{status.last4}</span>
                  ) : (
                    <span className="ml-2 text-muted">no key required</span>
                  )}
                </span>
              </>
            ) : (
              <span className="text-[11px] text-muted">No provider configured yet.</span>
            )}
          </div>

          <div>
            <label htmlFor="ai-provider" className="label mb-2 block">
              Provider
            </label>
            <select
              id="ai-provider"
              className="input"
              value={provider}
              onChange={(event) => {
                const next = event.target.value;
                setProvider(next);
                const found = AI_PROVIDERS.find((item) => item.id === next);
                setModel(found?.model ?? "");
              }}
            >
              {AI_PROVIDERS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label} — {item.hint}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="ai-model" className="label mb-2 block">
              Model
            </label>
            <input
              id="ai-model"
              className="input font-mono text-[13px]"
              placeholder={spec.model}
              value={model}
              onChange={(event) => setModel(event.target.value)}
              spellCheck={false}
            />
          </div>

          {spec.needsKey && (
            <div>
              <label htmlFor="ai-key" className="label mb-2 block">
                API key {status?.configured && status.provider === provider ? "(leave blank to keep the saved one)" : ""}
              </label>
              <input
                id="ai-key"
                type="password"
                className="input font-mono text-[13px]"
                placeholder={status?.last4 ? `••••••••${status.last4}` : "sk-…"}
                value={apiKey}
                onChange={(event) => setApiKey(event.target.value)}
                autoComplete="off"
              />
            </div>
          )}

          {saved && (
            <p className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">Saved: {saved}</p>
          )}
          {error && <p className="text-[11px] text-red-600 dark:text-red-400">{error}</p>}

          <p className="flex items-start gap-2 rounded-lg border border-line px-3 py-2 text-[11px] text-muted">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
            Explanations send only the isolated finding snippet and rule metadata. Offline-only mode blocks
            them entirely.
          </p>
        </div>

        <footer className="flex items-center justify-end gap-2 border-t border-line px-4 py-3">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void save()} disabled={busy}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
            Save settings
          </button>
        </footer>
      </div>
    </div>
  );
}
