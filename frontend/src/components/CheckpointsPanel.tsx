import { useCallback, useEffect, useState } from "react";
import { Archive, History, Loader2, RotateCcw, X } from "lucide-react";
import { ApiError, api } from "../api/client";
import type { CheckpointInfo } from "../types/contracts";

interface Props {
  open: boolean;
  workspace: string;
  onClose: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDate(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

export default function CheckpointsPanel({ open, workspace, onClose }: Props) {
  const [items, setItems] = useState<CheckpointInfo[]>([]);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!workspace) return;
    setBusy(true);
    setError(null);
    try {
      setItems(await api.listCheckpoints(workspace));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not load checkpoints");
    } finally {
      setBusy(false);
    }
  }, [workspace]);

  useEffect(() => {
    if (!open) return;
    setNotice(null);
    void load();
  }, [open, load]);

  if (!open) return null;

  const create = async () => {
    if (!workspace.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const created = await api.createCheckpoint(workspace, label.trim());
      setLabel("");
      setNotice(`Saved ${created.checkpoint_id} · ${created.file_count} files`);
      await load();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Snapshot failed");
    } finally {
      setBusy(false);
    }
  };

  const restore = async (checkpoint: CheckpointInfo) => {
    const confirmed = window.confirm(
      `Restore ${checkpoint.checkpoint_id}?\n\nFiles changed after ${formatDate(checkpoint.created_at)} will be reverted.`,
    );
    if (!confirmed) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.restoreCheckpoint(checkpoint.checkpoint_id, workspace);
      setNotice(
        `Restored ${result.restored_files} files · removed ${result.files_removed} created since the checkpoint`,
      );
      await load();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Restore failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-900/30 backdrop-blur-sm">
      <button type="button" aria-label="Close" className="absolute inset-0 cursor-default" onClick={onClose} />
      <aside className="relative flex h-full w-full max-w-[460px] flex-col border-l border-line bg-surface shadow-2xl">
        <header className="flex items-start justify-between border-b border-line px-4 py-3">
          <div>
            <h3 className="flex items-center gap-2 font-display text-sm font-bold tracking-[-0.02em] text-heading">
              <Archive className="h-4 w-4 text-flame" /> Vibe-checkpoints
            </h3>
            <p className="mt-1 max-w-[320px] truncate font-mono text-[11px] text-muted">{workspace}</p>
          </div>
          <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close panel">
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="border-b border-line px-4 py-3">
          <label htmlFor="checkpoint-label" className="label mb-2 block">
            New checkpoint label
          </label>
          <div className="flex gap-2">
            <input
              id="checkpoint-label"
              className="input flex-1"
              placeholder="before refactor"
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") void create();
              }}
            />
            <button type="button" className="btn-primary" onClick={() => void create()} disabled={busy}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <History className="h-4 w-4" />}
              Snapshot
            </button>
          </div>
          {notice && <p className="mt-2 font-mono text-[11px] text-emerald-600 dark:text-emerald-400">{notice}</p>}
          {error && <p className="mt-2 text-[11px] text-red-600 dark:text-red-400">{error}</p>}
        </div>

        <div className="flex-1 overflow-y-auto px-4 py-3">
          {items.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted">
              No checkpoints yet. Take one before a multi-file agent edit.
            </p>
          ) : (
            <ul className="space-y-2">
              {items.map((item) => (
                <li key={item.checkpoint_id} className="rounded-lg border border-line bg-surface p-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold text-heading">
                        {item.label || "Untitled checkpoint"}
                      </p>
                      <p className="mono mt-0.5 text-[11px] text-muted">{item.checkpoint_id}</p>
                    </div>
                    <button
                      type="button"
                      className="btn-ghost shrink-0 px-2 py-1 text-[11px]"
                      onClick={() => void restore(item)}
                      disabled={busy}
                    >
                      <RotateCcw className="h-3.5 w-3.5 text-accent" />
                      Restore
                    </button>
                  </div>
                  <dl className="mt-2 grid grid-cols-3 gap-2 text-[11px] text-muted">
                    <div>
                      <dt className="label">Files</dt>
                      <dd className="mono text-heading">{item.file_count}</dd>
                    </div>
                    <div>
                      <dt className="label">Size</dt>
                      <dd className="mono text-heading">{formatBytes(item.total_bytes)}</dd>
                    </div>
                    <div className="col-span-1">
                      <dt className="label">Taken</dt>
                      <dd className="mono text-heading">{formatDate(item.created_at)}</dd>
                    </div>
                  </dl>
                </li>
              ))}
            </ul>
          )}
        </div>
      </aside>
    </div>
  );
}
