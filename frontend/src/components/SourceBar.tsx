import { useState } from "react";
import {
  Archive,
  ChevronDown,
  ClipboardCopy,
  Download,
  FolderOpen,
  Github,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import type { GitHubScanRequest } from "../types/contracts";
import CheckpointsPanel from "./CheckpointsPanel";

interface Props {
  busy: boolean;
  onLocalScan: (path: string, offlineOnly: boolean) => Promise<void>;
  onGithubScan: (payload: GitHubScanRequest) => Promise<void>;
  agentsMd: string | null;
  githubMeta: { repo_url: string; branch: string } | null;
  onDismissAgentsMd: () => void;
}

type Mode = "local" | "github";

const isTauri = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export default function SourceBar({
  busy,
  onLocalScan,
  onGithubScan,
  agentsMd,
  githubMeta,
  onDismissAgentsMd,
}: Props) {
  const [mode, setMode] = useState<Mode>("local");
  const [path, setPath] = useState("");
  const [offlineOnly, setOfflineOnly] = useState(true);

  const [repoUrl, setRepoUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [token, setToken] = useState("");
  const [generateAgents, setGenerateAgents] = useState(true);

  const [agentsOpen, setAgentsOpen] = useState(true);
  const [copied, setCopied] = useState(false);
  const [checkpointsOpen, setCheckpointsOpen] = useState(false);

  const browse = async () => {
    try {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const picked = await open({ directory: true, multiple: false, title: "Select a project folder" });
      if (typeof picked === "string") setPath(picked);
    } catch {
      /* browser mode: the text input stays the source of truth */
    }
  };

  const runLocal = async () => {
    if (!path.trim() || busy) return;
    await onLocalScan(path.trim(), offlineOnly);
  };

  const runGithub = async () => {
    if (!repoUrl.trim() || busy) return;
    await onGithubScan({
      repo_url: repoUrl.trim(),
      branch: branch.trim() || "main",
      github_token: token.trim() || null,
      generate_agents_md: generateAgents,
    });
  };

  const copyAgents = async () => {
    if (!agentsMd) return;
    try {
      await navigator.clipboard.writeText(agentsMd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the download button still works */
    }
  };

  const downloadAgents = () => {
    if (!agentsMd) return;
    const blob = new Blob([agentsMd], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "AGENTS.md";
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="card p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-lg border border-line bg-slate-50 p-0.5 dark:bg-slate-500/10">
          {(
            [
              { id: "local" as Mode, label: "Local folder", icon: FolderOpen },
              { id: "github" as Mode, label: "GitHub repo", icon: Github },
            ]
          ).map((tab) => {
            const Icon = tab.icon;
            const active = mode === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setMode(tab.id)}
                aria-pressed={active}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  active ? "bg-surface text-heading shadow-sm ring-1 ring-line" : "text-muted hover:text-heading"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <span className="pill-sky">
            <ShieldCheck className="h-3 w-3" />
            {mode === "local" ? "Offline capable" : "Requires online mode"}
          </span>
          <button
            type="button"
            className="btn-ghost px-2.5 py-1.5 text-xs"
            onClick={() => setCheckpointsOpen(true)}
            disabled={mode !== "local" || !path.trim()}
            title={path.trim() ? "Snapshot this workspace" : "Choose a folder first"}
          >
            <Archive className="h-3.5 w-3.5 text-accent" />
            Checkpoints
          </button>
        </div>
      </div>

      {mode === "local" ? (
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <div className="flex-1">
            <label htmlFor="workspace" className="label mb-2 block">
              Workspace folder
            </label>
            <div className="flex gap-2">
              <div className="relative flex-1">
                <FolderOpen className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted" />
                <input
                  id="workspace"
                  className="input pl-9 font-mono text-[13px]"
                  placeholder="/home/you/projects/my-service"
                  value={path}
                  onChange={(event) => setPath(event.target.value)}
                  spellCheck={false}
                  autoComplete="off"
                />
              </div>
              {isTauri() && (
                <button type="button" className="btn-ghost" onClick={() => void browse()}>
                  <FolderOpen className="h-4 w-4 text-accent" />
                  Browse
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setOfflineOnly((value) => !value)}
              aria-pressed={offlineOnly}
              className={`badge px-3 py-1.5 transition ${
                offlineOnly
                  ? "border-info-border bg-info-tint text-info-fg"
                  : "border-line bg-slate-100 text-slate-600 dark:bg-slate-500/10 dark:text-slate-300"
              }`}
              title="Offline mode makes zero network calls."
            >
              {offlineOnly ? "Offline only" : "Network allowed"}
            </button>
            <button
              type="button"
              className="btn-primary border border-flame/60 shadow-pill"
              onClick={() => void runLocal()}
              disabled={busy || !path.trim()}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Scan folder
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_140px_auto]">
            <div>
              <label htmlFor="repo" className="label mb-2 block">
                Repository URL
              </label>
              <div className="relative">
                <Github className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted" />
                <input
                  id="repo"
                  className="input pl-9 font-mono text-[13px]"
                  placeholder="https://github.com/owner/repo"
                  value={repoUrl}
                  onChange={(event) => setRepoUrl(event.target.value)}
                  spellCheck={false}
                  autoComplete="off"
                />
              </div>
            </div>
            <div>
              <label htmlFor="branch" className="label mb-2 block">
                Branch
              </label>
              <input
                id="branch"
                className="input font-mono text-[13px]"
                value={branch}
                onChange={(event) => setBranch(event.target.value)}
                spellCheck={false}
                autoComplete="off"
              />
            </div>
            <div className="flex items-end">
              <button
                type="button"
                className="btn-primary w-full border border-flame/60 shadow-pill"
                onClick={() => void runGithub()}
                disabled={busy || !repoUrl.trim()}
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Github className="h-4 w-4" />}
                Audit repository
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[240px] flex-1">
              <label htmlFor="token" className="label mb-2 block">
                Personal access token (optional, private repos)
              </label>
              <input
                id="token"
                type="password"
                className="input font-mono text-[13px]"
                placeholder="ghp_… (never stored)"
                value={token}
                onChange={(event) => setToken(event.target.value)}
                autoComplete="off"
              />
            </div>
            <label className="flex items-center gap-2 pb-2 text-xs text-muted">
              <input
                type="checkbox"
                className="h-3.5 w-3.5 accent-[color:var(--accent)]"
                checked={generateAgents}
                onChange={(event) => setGenerateAgents(event.target.checked)}
              />
              Generate <span className="mono">AGENTS.md</span>
            </label>
          </div>
        </div>
      )}

      {agentsMd && githubMeta && (
        <div className="mt-3 rounded-lg border border-info-border bg-info-tint/40">
          <button
            type="button"
            onClick={() => setAgentsOpen((value) => !value)}
            aria-expanded={agentsOpen}
            className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left"
          >
            <span className="text-xs font-semibold text-heading">
              Architecture map · <span className="mono">{githubMeta.repo_url}</span>
              <span className="ml-2 font-normal text-muted">@{githubMeta.branch}</span>
            </span>
            <ChevronDown className={`h-4 w-4 text-muted transition ${agentsOpen ? "rotate-180" : ""}`} />
          </button>

          {agentsOpen && (
            <div className="border-t border-info-border px-3 py-2">
              <div className="mb-2 flex items-center gap-2">
                <button type="button" className="btn-ghost px-2 py-1 text-[11px]" onClick={() => void copyAgents()}>
                  <ClipboardCopy className="h-3.5 w-3.5 text-accent" />
                  {copied ? "Copied" : "Copy"}
                </button>
                <button type="button" className="btn-ghost px-2 py-1 text-[11px]" onClick={downloadAgents}>
                  <Download className="h-3.5 w-3.5 text-accent" />
                  Download
                </button>
                <button
                  type="button"
                  className="btn-ghost ml-auto px-2 py-1 text-[11px]"
                  onClick={onDismissAgentsMd}
                >
                  Dismiss
                </button>
              </div>
              <pre className="code-block max-h-56 overflow-auto p-3 text-[11.5px] leading-relaxed text-body">
                {agentsMd}
              </pre>
            </div>
          )}
        </div>
      )}

      <CheckpointsPanel
        open={checkpointsOpen}
        workspace={path.trim()}
        onClose={() => setCheckpointsOpen(false)}
      />
    </section>
  );
}
