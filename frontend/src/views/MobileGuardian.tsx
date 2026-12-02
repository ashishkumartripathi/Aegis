import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  Link2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  UserRound,
  X,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import { usePairingLink } from "../lib/usePairingLink";
import type { ApprovalGate, GuardianEvent, SyncStatus } from "../types/contracts";

interface Props {
  onOpenDevices: () => void;
}

const RISK_STYLE: Record<string, string> = {
  critical: "border-red-300 bg-red-50 text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300",
  high: "border-[#FDBA74] bg-[#FFF7ED] text-[#C2410C]",
  medium: "border-warn-border bg-warn-tint text-warn-fg",
  low: "border-line bg-slate-50 text-slate-600 dark:bg-slate-500/10 dark:text-slate-300",
};

const DECISION_STYLE: Record<string, string> = {
  block: "bg-red-500",
  require_approval: "bg-[#F59E0B]",
  allow: "bg-emerald-500",
  warn: "bg-sky",
};

function DiffBlock({ diff }: { diff: string }) {
  if (!diff.trim()) {
    return (
      <p className="mt-2 rounded border border-dashed border-line bg-surface-alt p-2 font-mono text-[11px] text-muted">
        no diff attached to this gate
      </p>
    );
  }
  return (
    <pre className="mt-2 max-h-56 overflow-auto rounded border border-line bg-code-bg py-1.5 font-mono text-[11px] leading-5">
      {diff.split("\n").map((line, index) => {
        const tone = line.startsWith("+")
          ? "text-emerald-700 dark:text-emerald-400"
          : line.startsWith("-")
            ? "text-red-600 dark:text-red-400"
            : line.startsWith("@@")
              ? "text-sky"
              : "text-body";
        return (
          <span key={index} className={`block px-2.5 ${tone}`}>
            {line || " "}
          </span>
        );
      })}
    </pre>
  );
}

export default function MobileGuardian({ onOpenDevices }: Props) {
  const [gates, setGates] = useState<ApprovalGate[]>([]);
  const [events, setEvents] = useState<GuardianEvent[]>([]);
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [resolved, setResolved] = useState<Record<string, "approved" | "blocked">>({});

  // A `codeguard://pair?...` link (scanned QR, or ?code= on a redirect) pre-fills
  // the form below; the user still taps Connect so a stray link cannot pair silently.
  const link = usePairingLink();
  const [code, setCode] = useState("");
  const [server, setServer] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [linking, setLinking] = useState(false);
  const [linkMessage, setLinkMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!link) return;
    setCode(link.code);
    if (link.host) setServer(link.host);
  }, [link]);

  const connect = async () => {
    setLinking(true);
    setError(null);
    setLinkMessage(null);
    try {
      const result = await api.completePairing(code, deviceName.trim() || "Mobile device", "mobile");
      setLinkMessage(`Linked as ${result.device.name}`);
      setCode("");
      await refresh();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Pairing failed");
    } finally {
      setLinking(false);
    }
  };

  const refresh = useCallback(async () => {
    try {
      const [nextGates, nextEvents, nextStatus] = await Promise.all([
        api.listApprovals("pending"),
        api.listGuardianEvents(25),
        api.syncStatus(),
      ]);
      setGates(nextGates);
      setEvents(nextEvents);
      setStatus(nextStatus);
      setError(null);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Companion link is not reachable");
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 4000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const decide = async (gate: ApprovalGate, decision: "approve" | "block") => {
    setBusy(gate.event_id);
    setError(null);
    try {
      await api.decideApproval(gate.event_id, decision, "");
      // Drop the card immediately: a remote approval must feel instant even when
      // the workstation takes a beat to echo it into its own stream.
      setGates((current) => current.filter((item) => item.event_id !== gate.event_id));
      setResolved((current) => ({
        ...current,
        [gate.event_id]: decision === "approve" ? "approved" : "blocked",
      }));
      await refresh();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not send the decision");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="app-canvas min-h-screen pb-10">
      <div className="h-[3px] w-full bg-top-accent" />

      <header className="sticky top-0 z-20 border-b border-line bg-surface/95 backdrop-blur">
        <div className="flex items-center justify-between gap-2 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="grid h-9 w-9 place-items-center rounded-xl bg-navy shadow-pill ring-1 ring-inset ring-white/10">
              <ShieldCheck className="h-4 w-4 text-white" strokeWidth={2.2} />
            </div>
            <div>
              <p className="font-display text-sm font-bold leading-tight tracking-[-0.02em] text-heading">
                CodeGuard<span className="text-flame"> AI</span>
              </p>
              <p className="flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.12em] text-muted">
                <Smartphone className="h-3 w-3" /> remote companion
              </p>
            </div>
          </div>
          <button type="button" className="btn-ghost px-2.5 py-2 text-[11px]" onClick={onOpenDevices}>
            <Activity className="h-3.5 w-3.5" />
            Devices
          </button>
        </div>
        <div className="flex items-center gap-3 border-t border-line px-4 py-1.5 font-mono text-[10px] uppercase tracking-[0.1em] text-muted">
          <span className="flex items-center gap-1">
            <span className={`h-1.5 w-1.5 rounded-full ${status ? "bg-emerald-500" : "bg-red-500"}`} />
            {status ? "linked" : "offline"}
          </span>
          <span>{status?.paired_devices ?? 0} devices</span>
          <span className="tabular-nums">{gates.length} pending</span>
          <span className="ml-auto">cursor {status?.cursor ?? 0}</span>
        </div>
      </header>

      <main className="px-4 pt-4">
        {error && (
          <p
            role="alert"
            className="mb-3 rounded-xl border border-red-300 bg-red-50 px-3 py-2 text-[12px] text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300"
          >
            {error}
          </p>
        )}

        {(!status || status.paired_devices === 0 || link) && (
          <section className="mb-4 rounded-xl border border-line bg-surface p-3">
            <h2 className="label mb-1.5 flex items-center gap-1.5">
              <Link2 className="h-3.5 w-3.5 text-flame" /> Link this device
            </h2>
            <p className="mb-2 text-[11px] leading-relaxed text-muted">
              Scan the QR on the workstation, or type the six digits from its Devices panel.
            </p>

            {link && (
              <p className="mb-2 break-all rounded border border-info-border bg-info-tint px-2 py-1 font-mono text-[10.5px] text-info-fg">
                scanned {link.raw.length > 52 ? `${link.raw.slice(0, 52)}…` : link.raw}
              </p>
            )}

            <div className="grid grid-cols-2 gap-2">
              <input
                className="input text-center font-mono text-lg tracking-[0.18em]"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="000000"
                value={code}
                onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
                aria-label="Six digit pairing code"
              />
              <input
                className="input font-mono text-[12px]"
                placeholder="host (auto-filled)"
                value={server}
                onChange={(event) => setServer(event.target.value)}
                spellCheck={false}
                aria-label="Workstation host"
              />
            </div>

            <input
              className="input mt-2 text-[12px]"
              placeholder="name this device, e.g. Pixel 9"
              value={deviceName}
              maxLength={48}
              onChange={(event) => setDeviceName(event.target.value)}
            />

            <button
              type="button"
              className="btn-primary mt-2 w-full justify-center py-2.5 text-[13px]"
              disabled={code.length !== 6 || linking}
              onClick={() => void connect()}
            >
              {linking ? <Loader2 className="h-4 w-4 animate-spin" /> : <Link2 className="h-4 w-4" />}
              Connect
            </button>

            {linkMessage && (
              <p className="mt-2 rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-300">
                {linkMessage}
              </p>
            )}
          </section>
        )}

        <section>
          <h2 className="label mb-2 flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 text-flame" /> Approval gates
          </h2>

          {gates.length === 0 ? (
            <div className="card p-5 text-center">
              <div className="mx-auto mb-2 grid h-10 w-10 place-items-center rounded-xl bg-accent-soft">
                <Check className="h-5 w-5 text-accent" />
              </div>
              <p className="text-sm font-semibold text-heading">Nothing waiting on you</p>
              <p className="mt-1 text-[11.5px] leading-relaxed text-muted">
                When an agent proposes something risky, the gate lands here and on the workstation at
                the same time.
              </p>
            </div>
          ) : (
            <ul className="space-y-3">
              {gates.map((gate) => {
                const open = expanded === gate.event_id;
                return (
                  <li key={gate.event_id} className="card overflow-hidden">
                    <button
                      type="button"
                      className="flex w-full items-start justify-between gap-2 p-3 text-left"
                      onClick={() => setExpanded(open ? null : gate.event_id)}
                      aria-expanded={open}
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={`badge ${RISK_STYLE[gate.risk_level] ?? RISK_STYLE.low}`}>
                            {gate.risk_level}
                          </span>
                          <span className="badge border-line bg-surface-alt text-muted">
                            {gate.agent}
                          </span>
                        </div>
                        <p className="mt-1.5 truncate font-mono text-[12px] font-semibold text-heading">
                          {gate.tool_name}
                          {gate.target_file ? ` · ${gate.target_file}` : ""}
                        </p>
                        <p className="mt-0.5 line-clamp-2 text-[11.5px] leading-snug text-body">
                          {gate.reason}
                        </p>
                      </div>
                      <ChevronDown
                        className={`mt-1 h-4 w-4 shrink-0 text-muted transition-transform ${open ? "rotate-180" : ""}`}
                      />
                    </button>

                    {open && <div className="px-3">
                      <DiffBlock diff={gate.diff} />
                    </div>}

                    <div className="mt-2 grid grid-cols-2 gap-2 border-t border-line p-2.5">
                      <button
                        type="button"
                        className="btn-danger justify-center py-3 text-[13px]"
                        disabled={busy !== null}
                        onClick={() => void decide(gate, "block")}
                      >
                        {busy === gate.event_id ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <X className="h-4 w-4" />
                        )}
                        Block
                      </button>
                      <button
                        type="button"
                        className="btn-primary justify-center py-3 text-[13px]"
                        disabled={busy !== null}
                        onClick={() => void decide(gate, "approve")}
                      >
                        {busy === gate.event_id ? (
                          <Loader2 className="h-4 w-4 animate-spin" />
                        ) : (
                          <Check className="h-4 w-4" />
                        )}
                        Approve
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {Object.keys(resolved).length > 0 && (
          <section className="mt-4">
            <h2 className="label mb-2">Sent from this device</h2>
            <ul className="space-y-1.5">
              {Object.entries(resolved).map(([eventId, verdict]) => (
                <li
                  key={eventId}
                  className="flex items-center justify-between rounded-lg border border-line bg-surface px-3 py-2 font-mono text-[11px]"
                >
                  <span className="truncate text-muted">{eventId}</span>
                  <span
                    className={
                      verdict === "approved"
                        ? "font-bold text-emerald-600 dark:text-emerald-400"
                        : "font-bold text-red-600 dark:text-red-400"
                    }
                  >
                    {verdict}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}

        <section className="mt-5">
          <h2 className="label mb-2 flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5 text-sky" /> Live on the workstation
          </h2>
          {events.length === 0 ? (
            <p className="rounded-lg border border-dashed border-line bg-surface-alt p-4 text-center text-[11.5px] text-muted">
              No agent activity yet.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {events.map((event) => (
                <li key={event.event_id} className="rounded-lg border border-line bg-surface p-2.5">
                  <div className="flex items-center gap-2">
                    <span
                      className={`h-1.5 w-1.5 shrink-0 rounded-full ${DECISION_STYLE[event.decision] ?? "bg-slate-400"}`}
                    />
                    <span className="truncate font-mono text-[11px] font-semibold text-heading">
                      {event.tool_name}
                    </span>
                    <span className="ml-auto shrink-0 font-mono text-[10px] text-muted">
                      {new Date(event.created_at).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </span>
                  </div>
                  <p className="mt-0.5 line-clamp-2 pl-3.5 text-[11px] leading-snug text-muted">
                    {event.reason}
                  </p>
                  <p className="mt-0.5 flex items-center gap-1 pl-3.5 font-mono text-[10px] text-muted">
                    <UserRound className="h-2.5 w-2.5" />
                    {event.agent}
                    {event.target_file ? ` · ${event.target_file}` : ""}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </main>
    </div>
  );
}
