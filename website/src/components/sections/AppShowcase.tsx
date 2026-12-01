import { useState } from "react";
import {
  ArrowUpRight,
  CheckCircle2,
  FolderOpen,
  GitBranch,
  LayoutDashboard,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { appTabs, guardianStream, localScan, repoAudit, type AppTabId } from "../../data/integrations";

const TAB_ICON: Record<AppTabId, typeof LayoutDashboard> = {
  guardian: LayoutDashboard,
  local: FolderOpen,
  github: GitBranch,
};

const VERDICT_STYLE: Record<string, string> = {
  allow: "border-lime/30 bg-lime/10 text-lime",
  warn: "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400",
  block: "border-crimson/30 bg-crimson/10 text-crimson",
};

const SEVERITY_STYLE: Record<string, string> = {
  critical: "text-crimson",
  high: "text-crimson/80",
  medium: "text-amber-600 dark:text-amber-400",
  low: "text-ash",
};

export default function AppShowcase() {
  const [tab, setTab] = useState<AppTabId>("guardian");
  const active = appTabs.find((item) => item.id === tab) ?? appTabs[0];

  return (
    <section id="showcase" className="relative border-t border-hair bg-obsidian py-20 md:py-28">
      <div className="mx-auto max-w-[1280px] px-5 md:px-8">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="font-mono text-[10.5px] uppercase tracking-[0.2em] text-ash">
              The application
            </p>
            <h2 className="mt-4 max-w-[640px] text-[clamp(1.75rem,3vw,2.5rem)]">
              One window. Every job the app actually does.
            </h2>
          </div>
          <p className="max-w-[320px] text-[15px] leading-[1.6] text-ash">
            Three workflows, no terminal required. The CLI and MCP server do the same work headless.
          </p>
        </div>

        {/* Tabs */}
        <div className="mt-9 flex flex-wrap gap-2">
          {appTabs.map((item) => {
            const Icon = TAB_ICON[item.id];
            const on = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                aria-pressed={on}
                className={`flex items-center gap-2 rounded-lg border px-3.5 py-2 text-[13px] font-medium transition-colors ${
                  on
                    ? "border-lime/40 bg-lime/10 text-lime"
                    : "border-hair text-ash hover:border-hair-strong hover:text-chalk"
                }`}
              >
                <Icon className="h-3.5 w-3.5" strokeWidth={2} />
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="mt-6 grid gap-6 lg:grid-cols-[1.62fr_1fr]">
          {/* ------------------------------------------------- window mockup */}
          <div className="overflow-hidden rounded-xl border border-hair bg-carbon shadow-[var(--surface-shadow-lg)]">
            {/* chrome */}
            <div className="flex items-center gap-3 border-b border-hair bg-carbon-2 px-4 py-2.5">
              <span className="flex gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-crimson/60" />
                <span className="h-2.5 w-2.5 rounded-full bg-amber-400/60" />
                <span className="h-2.5 w-2.5 rounded-full bg-lime/60" />
              </span>
              <p className="truncate font-mono text-[11px] text-ash">
                CodeGuard AI — {tab === "github" ? repoAudit.url : localScan.folder}
              </p>
              <span className="ml-auto rounded border border-hair px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em] text-ash">
                local
              </span>
            </div>

            <div className="flex min-h-[360px]">
              {/* sidebar */}
              <aside className="hidden w-[150px] shrink-0 border-r border-hair p-2.5 sm:block">
                {appTabs.map((item) => {
                  const Icon = TAB_ICON[item.id];
                  const on = tab === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => setTab(item.id)}
                      className={`mb-1 flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[12px] transition-colors ${
                        on ? "bg-lime/10 text-lime" : "text-ash hover:bg-carbon-2 hover:text-chalk"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" strokeWidth={2} />
                      {item.label}
                    </button>
                  );
                })}
                <div className="mt-4 border-t border-hair pt-3">
                  <p className="px-2 font-mono text-[9px] uppercase tracking-[0.14em] text-ash/80">
                    engine
                  </p>
                  <p className="mt-1 px-2 font-mono text-[10.5px] text-chalk">ast-v2 · offline</p>
                </div>
              </aside>

              {/* panel */}
              <div key={tab} className="min-w-0 flex-1 animate-[fadeUp_0.35s_ease-out] p-4">
                {tab === "guardian" && <GuardianPanel />}
                {tab === "local" && <LocalPanel />}
                {tab === "github" && <GithubPanel />}
              </div>
            </div>
          </div>

          {/* ------------------------------------------------------- copy */}
          <div className="flex flex-col justify-between rounded-xl border border-hair bg-carbon/50 p-5">
            <div>
              <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-hair bg-carbon text-lime">
                {(() => {
                  const Icon = TAB_ICON[active.id];
                  return <Icon className="h-4 w-4" strokeWidth={1.9} />;
                })()}
              </span>
              <h3 className="mt-4 text-[20px]">{active.title}</h3>
              <p className="mt-2.5 text-[15px] leading-[1.6] text-ash">{active.blurb}</p>

              <ul className="mt-5 space-y-2">
                {active.points.map((point) => (
                  <li key={point} className="flex items-start gap-2 text-[13.5px] text-ash">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-lime" strokeWidth={2} />
                    {point}
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-6 flex items-center justify-between border-t border-hair pt-4">
              <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-ash">
                desktop · mobile · cli
              </span>
              <a
                href="#download"
                className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.14em] text-lime hover:underline"
              >
                get the app
                <ArrowUpRight className="h-3 w-3" />
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* --------------------------------------------------------------- panels */

function GuardianPanel() {
  return (
    <div>
      <div className="mb-3 grid grid-cols-3 gap-2">
        {[
          { label: "blocked", value: "2", tone: "text-crimson" },
          { label: "approved", value: "3", tone: "text-lime" },
          { label: "median", value: "1.1ms", tone: "text-chalk" },
        ].map((stat) => (
          <div key={stat.label} className="rounded-md border border-hair bg-carbon-2 px-2.5 py-2">
            <p className={`font-mono text-[15px] font-semibold tabular-nums ${stat.tone}`}>{stat.value}</p>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-ash">{stat.label}</p>
          </div>
        ))}
      </div>

      <div className="overflow-hidden rounded-md border border-hair">
        <div className="grid grid-cols-[46px_1fr_64px_48px] gap-2 border-b border-hair bg-carbon-2 px-2.5 py-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-ash">
          <span>time</span>
          <span>tool · target</span>
          <span>verdict</span>
          <span className="text-right">lat</span>
        </div>
        <div className="max-h-[228px] overflow-y-auto scrollbar-none">
          {guardianStream.map((row) => (
            <div
              key={`${row.time}-${row.tool}`}
              className="grid grid-cols-[46px_1fr_64px_48px] items-center gap-2 border-b border-hair/60 px-2.5 py-1.5 last:border-0"
            >
              <span className="font-mono text-[9.5px] tabular-nums text-ash/70">{row.time}</span>
              <span className="min-w-0">
                <span className="block truncate font-mono text-[10.5px] text-chalk">{row.tool}</span>
                <span className="block truncate font-mono text-[9.5px] text-ash">{row.target}</span>
              </span>
              <span
                className={`rounded border px-1 py-0.5 text-center font-mono text-[8.5px] uppercase tracking-[0.1em] ${VERDICT_STYLE[row.verdict]}`}
              >
                {row.verdict}
              </span>
              <span className="text-right font-mono text-[9.5px] tabular-nums text-ash">{row.ms}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-2.5 flex items-center justify-between rounded-md border border-lime/25 bg-lime/[0.06] px-2.5 py-2">
        <span className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.1em] text-lime">
          <ShieldCheck className="h-3 w-3" /> 1 patch ready for approval
        </span>
        <span className="rounded bg-lime px-2 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-[0.1em] text-[color:var(--accent-contrast)]">
          review
        </span>
      </div>
    </div>
  );
}

function LocalPanel() {
  return (
    <div>
      <div className="mb-3 flex items-center gap-2 rounded-md border border-hair bg-carbon-2 px-2.5 py-2">
        <FolderOpen className="h-3.5 w-3.5 text-lime" />
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-chalk">{localScan.folder}</span>
        <span className="rounded border border-lime/30 bg-lime/10 px-1.5 py-0.5 font-mono text-[8.5px] uppercase tracking-[0.1em] text-lime">
          offline
        </span>
      </div>

      <div className="grid grid-cols-4 gap-2">
        {[
          { label: "files", value: String(localScan.files) },
          { label: "lines", value: localScan.lines },
          { label: "elapsed", value: localScan.duration },
          { label: "network", value: localScan.network },
        ].map((stat) => (
          <div key={stat.label} className="rounded-md border border-hair bg-carbon-2 px-2 py-1.5">
            <p className="truncate font-mono text-[12px] font-semibold tabular-nums text-chalk">
              {stat.value}
            </p>
            <p className="font-mono text-[8.5px] uppercase tracking-[0.1em] text-ash">{stat.label}</p>
          </div>
        ))}
      </div>

      <div className="mt-3 overflow-hidden rounded-md border border-hair">
        <div className="flex items-center justify-between border-b border-hair bg-carbon-2 px-2.5 py-1.5">
          <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-ash">
            findings · protect {localScan.protect} · verify {localScan.verify}
          </span>
          <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-crimson">
            {localScan.blocked} blocked
          </span>
        </div>
        {localScan.findings.map((finding) => (
          <div
            key={finding.rule}
            className="flex items-center gap-2 border-b border-hair/60 px-2.5 py-1.5 last:border-0"
          >
            <span className="w-11 shrink-0 font-mono text-[9px] uppercase tracking-[0.06em] text-ash">
              {finding.severity}
            </span>
            <span className={`shrink-0 font-mono text-[10px] ${SEVERITY_STYLE[finding.severity]}`}>
              {finding.rule}
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-[10px] text-chalk">{finding.where}</span>
            <span className="hidden truncate font-mono text-[9.5px] text-ash sm:block">{finding.note}</span>
          </div>
        ))}
      </div>

      <p className="mt-2.5 flex items-center gap-1.5 font-mono text-[9.5px] uppercase tracking-[0.1em] text-ash">
        <CheckCircle2 className="h-3 w-3 text-lime" />
        report written to .codeguard/report.html
      </p>
    </div>
  );
}

function GithubPanel() {
  return (
    <div>
      <div className="mb-3 flex items-center gap-2 rounded-md border border-hair bg-carbon-2 px-2.5 py-2">
        <GitBranch className="h-3.5 w-3.5 text-lime" />
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-chalk">{repoAudit.url}</span>
        <span className="rounded border border-hair px-1.5 py-0.5 font-mono text-[8.5px] uppercase tracking-[0.1em] text-ash">
          {repoAudit.branch}
        </span>
      </div>

      <div className="grid grid-cols-4 gap-2">
        {[
          { label: "files", value: String(repoAudit.files) },
          { label: "symbols", value: repoAudit.symbols },
          { label: "commits", value: repoAudit.commits },
          { label: "cloned in", value: repoAudit.duration },
        ].map((stat) => (
          <div key={stat.label} className="rounded-md border border-hair bg-carbon-2 px-2 py-1.5">
            <p className="truncate font-mono text-[12px] font-semibold tabular-nums text-chalk">
              {stat.value}
            </p>
            <p className="font-mono text-[8.5px] uppercase tracking-[0.1em] text-ash">{stat.label}</p>
          </div>
        ))}
      </div>

      <div className="mt-3 space-y-1.5">
        {repoAudit.report.map((row) => {
          const clean = row.status.includes("written");
          return (
            <div
              key={row.area}
              className="flex items-center gap-2 rounded-md border border-hair bg-carbon-2 px-2.5 py-1.5"
            >
              {clean ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-lime" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-crimson" />
              )}
              <span className="w-[112px] shrink-0 truncate font-mono text-[10px] text-ash">{row.area}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-chalk">{row.status}</span>
              <span className="hidden truncate font-mono text-[9.5px] text-ash sm:block">{row.detail}</span>
            </div>
          );
        })}
      </div>

      <p className="mt-2.5 flex items-center gap-1.5 font-mono text-[9.5px] uppercase tracking-[0.1em] text-ash">
        <XCircle className="h-3 w-3 text-crimson" />3 imports need attention
      </p>
    </div>
  );
}
