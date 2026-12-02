import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  Laptop,
  Loader2,
  RefreshCw,
  Smartphone,
  Tablet,
  Trash2,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { ApiError, api } from "../api/client";
import type { PairingInit, SyncDevice, SyncStatus } from "../types/contracts";

interface Props {
  onClose: () => void;
}

const KIND_ICON = {
  desktop: Laptop,
  mobile: Smartphone,
  web: Tablet,
} as const;

function relative(iso: string | null): string {
  if (!iso) return "never";
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

export default function DevicesPanel({ onClose }: Props) {
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [devices, setDevices] = useState<SyncDevice[]>([]);
  const [pairing, setPairing] = useState<PairingInit | null>(null);
  const [busy, setBusy] = useState<"pair" | "sync" | string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<"code" | "uri" | null>(null);
  const [now, setNow] = useState(Date.now());

  const refresh = useCallback(async () => {
    try {
      const [nextStatus, nextDevices] = await Promise.all([api.syncStatus(), api.listDevices()]);
      setStatus(nextStatus);
      setDevices(nextDevices);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not read sync state");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Countdown + device "last seen" only need to tick while the panel is open.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onClose]);

  const remaining = useMemo(() => {
    if (!pairing) return 0;
    return Math.max(0, Math.round((new Date(pairing.expires_at).getTime() - now) / 1000));
  }, [pairing, now]);

  const startPairing = async () => {
    setBusy("pair");
    setError(null);
    setMessage(null);
    try {
      setPairing(await api.startPairing());
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not start pairing");
    } finally {
      setBusy(null);
    }
  };

  const syncNow = async () => {
    setBusy("sync");
    setError(null);
    try {
      const result = await api.syncNow();
      setMessage(
        result.offline
          ? `Offline — ${result.queued} change(s) queued locally`
          : `Synced ${result.sent} change(s) · cursor ${result.cursor}`,
      );
      await refresh();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Sync failed");
    } finally {
      setBusy(null);
    }
  };

  const revoke = async (deviceId: string) => {
    setBusy(deviceId);
    setError(null);
    try {
      await api.revokeDevice(deviceId);
      setMessage("Device revoked — its token no longer authenticates");
      await refresh();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not revoke the device");
    } finally {
      setBusy(null);
    }
  };

  const copy = async (value: string, which: "code" | "uri") => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(which);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      setError("Clipboard is unavailable in this context");
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex items-end justify-center bg-navy/40 p-0 backdrop-blur-sm sm:items-center sm:p-6" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Devices and sync"
        className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-t-2xl border border-line bg-surface shadow-drawer sm:rounded-2xl"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-line bg-surface px-5 py-4">
          <div>
            <h2 className="font-display text-base font-bold tracking-[-0.02em] text-heading">
              Devices &amp; sync
            </h2>
            <p className="mt-0.5 text-[11px] leading-relaxed text-muted">
              Pair a phone to approve patches from anywhere. The journal is encrypted with a
              workspace key that never leaves your devices.
            </p>
          </div>
          <button type="button" className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="space-y-5 p-5">
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <p className="label">Mode</p>
              <p className="mt-1.5 flex items-center gap-1.5 font-mono text-sm font-bold text-heading">
                {status?.offline_only ? (
                  <WifiOff className="h-3.5 w-3.5 text-[#F59E0B]" />
                ) : (
                  <Wifi className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                )}
                {status?.offline_only ? "offline" : "online"}
              </p>
            </div>
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <p className="label">Devices</p>
              <p className="mt-1.5 font-mono text-sm font-bold tabular-nums text-heading">
                {status?.paired_devices ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <p className="label">Pending gates</p>
              <p className="mt-1.5 font-mono text-sm font-bold tabular-nums text-[#F58220]">
                {status?.pending_approvals ?? 0}
              </p>
            </div>
            <div className="rounded-lg border border-line bg-surface-alt p-3">
              <p className="label">Cached changes</p>
              <p className="mt-1.5 font-mono text-sm font-bold tabular-nums text-sky">
                {status?.queued_changes ?? 0}
              </p>
            </div>
          </section>

          <section className="rounded-lg border border-line bg-surface p-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="label flex items-center gap-1.5">
                  <Smartphone className="h-3.5 w-3.5 text-flame" /> Pair a mobile device
                </h3>
                <p className="mt-1 max-w-md text-[11px] leading-relaxed text-muted">
                  Scan the code with the CodeGuard app, or type the six digits. The code is single
                  use and expires in five minutes.
                </p>
              </div>
              <button
                type="button"
                className="btn-primary"
                onClick={() => void startPairing()}
                disabled={busy !== null}
              >
                {busy === "pair" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Smartphone className="h-4 w-4" />}
                {pairing ? "New code" : "Generate code"}
              </button>
            </div>

            {pairing && (
              <div className="mt-3 space-y-3 border-t border-dashed border-line pt-3">
                <div className="flex flex-wrap items-center gap-4">
                  <div className="rounded-xl border border-line bg-white p-2 shadow-sm dark:bg-white">
                    <QRCodeSVG
                      value={pairing.qr_payload}
                      size={132}
                      level="M"
                      marginSize={0}
                      aria-label="Pairing QR code"
                    />
                  </div>
                  <div className="min-w-0 flex-1 space-y-1">
                    <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
                      scan with the camera
                    </p>
                    <p className="text-[11px] leading-relaxed text-body">
                      Opens the CodeGuard app and fills in the code for you. The QR contains the
                      workspace key, so treat a screenshot like a password.
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void copy(pairing.code, "code")}
                    className="group flex items-center gap-3 rounded-xl border border-line bg-code-bg px-4 py-3"
                    title="Copy the code"
                  >
                    <span className="font-mono text-2xl font-bold tracking-[0.22em] tabular-nums text-heading">
                      {pairing.code}
                    </span>
                    {copied === "code" ? (
                      <Check className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="h-4 w-4 text-muted group-hover:text-heading" />
                    )}
                  </button>
                  <div className="text-[11px] leading-relaxed text-muted">
                    <p className={remaining > 0 ? "font-mono text-info-fg" : "font-mono text-red-600 dark:text-red-400"}>
                      {remaining > 0 ? `expires in ${Math.floor(remaining / 60)}m ${remaining % 60}s` : "expired — generate a new code"}
                    </p>
                    <p className="mt-0.5">
                      workspace <span className="font-mono text-heading">{pairing.workspace_fingerprint}</span>
                    </p>
                  </div>
                </div>

                <div className="rounded-lg border border-line bg-surface-alt p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
                      deep link · QR payload
                    </p>
                    <button
                      type="button"
                      className="btn-ghost px-1.5 py-1"
                      onClick={() => void copy(pairing.qr_payload, "uri")}
                    >
                      {copied === "uri" ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      copy
                    </button>
                  </div>
                  <p className="mt-1 break-all font-mono text-[10.5px] leading-relaxed text-body">
                    {pairing.qr_payload}
                  </p>
                </div>
              </div>
            )}
          </section>

          <section>
            <div className="mb-2 flex items-center justify-between">
              <h3 className="label">Paired devices</h3>
              <button type="button" className="btn-ghost px-2 py-1" onClick={() => void refresh()}>
                <RefreshCw className="h-3.5 w-3.5" /> refresh
              </button>
            </div>

            {devices.length === 0 ? (
              <p className="rounded-lg border border-dashed border-line bg-surface-alt p-4 text-center text-xs text-muted">
                No devices yet. Pair a phone to approve patches away from the keyboard.
              </p>
            ) : (
              <ul className="space-y-2">
                {devices.map((device) => {
                  const Icon = KIND_ICON[device.kind] ?? Laptop;
                  return (
                    <li
                      key={device.device_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface p-3"
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <span className="grid h-9 w-9 place-items-center rounded-lg border border-line bg-surface-alt text-flame">
                          <Icon className="h-4 w-4" />
                        </span>
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold text-heading">{device.name}</p>
                          <p className="truncate font-mono text-[10.5px] text-muted">
                            {device.kind} · {device.platform || "unknown"} · seen {relative(device.last_seen_at)} · cursor {device.pull_cursor}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-red-600 dark:text-red-400"
                        onClick={() => void revoke(device.device_id)}
                        disabled={busy !== null}
                        title="Revoke this device"
                      >
                        {busy === device.device_id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Trash2 className="h-3.5 w-3.5" />
                        )}
                        revoke
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {message && (
            <p className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-[11.5px] text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300">
              {message}
            </p>
          )}
          {error && (
            <p className="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-[11.5px] text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300">
              {error}
            </p>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
            <p className="font-mono text-[10.5px] text-muted">
              last sync {relative(status?.last_sync_at ?? null)} · cursor {status?.cursor ?? 0}
            </p>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => void syncNow()}
              disabled={busy !== null}
            >
              {busy === "sync" ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              Sync now
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
