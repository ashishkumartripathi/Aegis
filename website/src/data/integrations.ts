import type { OsId } from "../lib/os";

/* ------------------------------------------------------------------ MCP / CLI */

export interface McpTab {
  id: string;
  label: string;
  kicker: string;
  filename: string;
  language: "json" | "bash";
  code: string;
  hint: string;
}

export const mcpTabs: McpTab[] = [
  {
    id: "antigravity",
    label: "Antigravity",
    kicker: "Google Antigravity",
    filename: "mcp_config.json",
    language: "json",
    code: `{
  "mcpServers": {
    "codeguard": {
      "command": "codeguard",
      "args": ["mcp"],
      "env": { "CODEGUARD_ROOT": "\${workspaceFolder}" }
    }
  }
}`,
    hint: "Drop this beside your Antigravity settings, then reload the agent.",
  },
  {
    id: "claude-code",
    label: "Claude Code",
    kicker: "Anthropic Claude Code",
    filename: "terminal",
    language: "bash",
    code: `claude mcp add codeguard -- codeguard mcp

# optional: wire the runtime guardrail hooks
codeguard hook install --agent claude-code`,
    hint: "Two commands: the MCP server for tools, the hooks for pre-write interception.",
  },
  {
    id: "codex",
    label: "Codex",
    kicker: "OpenAI Codex",
    filename: "~/.codex/config.toml",
    language: "bash",
    code: `[mcp_servers.codeguard]
command = "codeguard"
args = ["mcp"]

[hooks.pre_tool]
command = "codeguard hook pre-tool --agent codex"`,
    hint: "Codex reads the same guardrail binary, so verdicts stay identical.",
  },
  {
    id: "cursor",
    label: "Cursor",
    kicker: "Cursor & Windsurf",
    filename: ".cursor/mcp.json",
    language: "json",
    code: `{
  "mcpServers": {
    "codeguard": {
      "command": "codeguard",
      "args": ["mcp"]
    }
  }
}`,
    hint: "Commit this file so every teammate inherits the same guardrails.",
  },
  {
    id: "cli",
    label: "CLI",
    kicker: "Standalone",
    filename: "terminal",
    language: "bash",
    code: `codeguard init          # index the repo, write policy
codeguard scan .        # protect + verify, full report
codeguard checkpoint    # snapshot before a multi-file agent run
codeguard mcp           # speak MCP over stdio`,
    hint: "Everything the app does, available as a scriptable pipe.",
  },
];

export const cliInstall = {
  winget: "winget install CodeGuard.CLI",
  brew: "brew install codeguard-ai/tap/codeguard",
  pipx: "pipx install codeguard-ai",
};

/* ------------------------------------------------------------------ downloads */

export interface Installer {
  id: OsId;
  os: string;
  arch: string;
  formats: string[];
  size: string;
  filename: string;
  cta: string;
  /** Absolute download URL (GitHub Release asset). Falls back to /downloads/<filename>. */
  url?: string;
  features: string[];
  /** Real SHA-256 of the published artifact, filled in by publish-installer.ps1. */
  sha256?: string;
}

/**
 * Desktop builds are published as GitHub Release assets, not as files in
 * `website/public/downloads/` — that directory is gitignored, so a static host
 * would deploy the card but 404 the binary. Keep one base constant here so a
 * version bump is a single edit.
 */
export const RELEASE_BASE =
  "https://github.com/ashishkumartripathi/CodeGuard-AI/releases/download/v1.0.0";

/** Where a download card should point: store page, release asset, or local file. */
export function installerHref(item: Installer): string {
  return item.url ?? `/downloads/${item.filename}`;
}

export const release = {
  version: "v1.0.0",
  channel: "stable",
  date: "November 2026",
  /** Multi-platform manifest attached to the same release. */
  checksumsUrl: `${RELEASE_BASE}/SHA256SUMS`,
  releaseUrl: "https://github.com/ashishkumartripathi/CodeGuard-AI/releases/tag/v1.0.0",
};

export const installers: Installer[] = [
  {
    id: "windows",
    os: "Windows",
    arch: "10 / 11 · x64 & ARM64",
    formats: [".exe", ".msi"],
    size: "41 MB",
    filename: "CodeGuard-1.0.0-win-x64.exe",
    url: `${RELEASE_BASE}/CodeGuard-1.0.0-win-x64.exe`,
    cta: "Download for Windows",
    features: ["System Tray Guardian", "Offline folder audits", "Native keychain vault"],
  },
  {
    id: "macos",
    os: "macOS",
    arch: "Apple Silicon · Intel build attached",
    formats: [".dmg"],
    size: "52 MB",
    filename: "CodeGuard-1.0.0-aarch64.dmg",
    url: `${RELEASE_BASE}/CodeGuard-1.0.0-aarch64.dmg`,
    cta: "Download for macOS",
    features: ["Native arm64 + x64 dmg", "Keychain integration", "Menu bar guardian"],
  },
  {
    id: "linux",
    os: "Linux",
    arch: "Ubuntu · Debian · Fedora · Arch",
    formats: [".AppImage", ".deb"],
    size: "47 MB",
    filename: "CodeGuard-1.0.0-x86_64.AppImage",
    url: `${RELEASE_BASE}/CodeGuard-1.0.0-x86_64.AppImage`,
    cta: "Download for Linux",
    features: ["AppImage + .deb", "systemd socket", "Headless MCP server"],
  },
  {
    id: "ios",
    os: "iOS",
    arch: "iPhone & iPad · 17+",
    formats: ["App Store"],
    size: "24 MB",
    filename: "CodeGuard iOS",
    cta: "Open App Store",
    features: ["Remote approval gate", "Live diff review", "Cross-device sync"],
  },
  {
    id: "android",
    os: "Android",
    arch: "Google Play · 12+",
    formats: ["Google Play", ".apk"],
    size: "26 MB",
    filename: "CodeGuard-1.0.0-android.apk",
    cta: "Open Google Play",
    features: ["Approval gate on the go", "Push alerts for blocks", "Sync with desktop"],
  },
];

/* ---------------------------------------------------------------- app showcase */

export type AppTabId = "guardian" | "local" | "github";

export interface AppTab {
  id: AppTabId;
  label: string;
  title: string;
  blurb: string;
  points: string[];
}

export const appTabs: AppTab[] = [
  {
    id: "guardian",
    label: "Guardian",
    title: "Live guardian dashboard",
    blurb:
      "Every tool call your agents make streams into one window: what they wrote, what the guard said, and the exact millisecond it took.",
    points: ["Interception stream", "Secrets redacted at the source", "One-click patch approval"],
  },
  {
    id: "local",
    label: "Folder scan",
    title: "Offline folder scanner",
    blurb:
      "Point the app at any folder on your machine. AST rules, secret patterns and dependency audits run with the network cable out.",
    points: ["Drag a folder, get a report", "Zero network requests", "Protect + Verify in one pass"],
  },
  {
    id: "github",
    label: "GitHub",
    title: "Repository auditor",
    blurb:
      "Paste a repository URL and CodeGuard clones it, maps the architecture to AGENTS.md, verifies every import and returns a full report.",
    points: ["Public or private repos", "Architecture map generated", "Quality and security report"],
  },
];

export const guardianStream = [
  { time: "14:02:11", tool: "write_to_file", target: "src/billing/checkout.py", verdict: "allow", detail: "signature matches declared manifest", ms: "1.4" },
  { time: "14:02:14", tool: "write_to_file", target: "src/billing/checkout.py", verdict: "block", detail: "secret guard · sk_live_… withheld", ms: "0.9" },
  { time: "14:02:19", tool: "run_command", target: "rm -rf ./dist", verdict: "block", detail: "destructive pattern", ms: "0.8" },
  { time: "14:02:26", tool: "replace_file_content", target: "utils/config.py", verdict: "warn", detail: "yaml.load · safe_load available", ms: "1.2" },
  { time: "14:02:31", tool: "edit", target: "auth/session.py", verdict: "allow", detail: "symbol surface verified", ms: "1.1" },
  { time: "14:02:38", tool: "apply_patch", target: "utils/config.py", verdict: "allow", detail: "sandbox · tests ok · re-scan ok", ms: "9.8" },
] as const;

export const localScan = {
  folder: "~/Projects/acme-api",
  files: 412,
  lines: "38,904",
  duration: "6.2 s",
  network: "0 requests",
  protect: 12,
  verify: 3,
  blocked: 2,
  findings: [
    { rule: "CG-SQLI", severity: "critical", where: "app.py:29", note: "f-string query" },
    { rule: "CG-SECRET", severity: "high", where: "auth.py:8", note: "key in source" },
    { rule: "CG-SYMBOL", severity: "high", where: "billing.py:17", note: "import not found" },
    { rule: "CG-YAML", severity: "medium", where: "utils.py:12", note: "unsafe loader" },
  ],
};

export const repoAudit = {
  url: "github.com/acme/checkout-service",
  branch: "main",
  files: 284,
  symbols: "18,402",
  commits: "1,284",
  duration: "11.4 s",
  report: [
    { area: "Architecture map", status: "AGENTS.md written", detail: "34 modules · 6 boundaries" },
    { area: "Import verification", status: "3 unverified", detail: "closest matches suggested" },
    { area: "Secrets", status: "1 redacted", detail: "history scanned, value withheld" },
    { area: "Dependencies", status: "2 advisories", detail: "pinned in requirements.txt" },
  ],
};

/* ------------------------------------------------------------------ simulator */

export type SimKind = "cmd" | "agent" | "block" | "ok" | "warn" | "patch" | "info";

export interface SimLine {
  kind: SimKind;
  text: string;
  meta?: string;
}

export const scenarioWithout: SimLine[] = [
  { kind: "cmd", text: "you › Build the Stripe checkout endpoint", meta: "0.0s" },
  { kind: "agent", text: "agent › writing src/billing/checkout.py", meta: "0.6s" },
  { kind: "warn", text: "+ from stripe import stripe_fast_checkout_v9", meta: "invented symbol" },
  { kind: "warn", text: '+ STRIPE_KEY = "sk_live_51H8xQ…"', meta: "secret in source" },
  { kind: "warn", text: "+ subprocess.run(cmd, shell=True)", meta: "shell injection" },
  { kind: "info", text: "$ pytest -q", meta: "1.9s" },
  { kind: "block", text: "ImportError: cannot import name 'stripe_fast_checkout_v9'", meta: "collection failed" },
  { kind: "block", text: "fatal › repo broken · live key committed to git", meta: "shipped to main" },
];

export const scenarioWith: SimLine[] = [
  { kind: "cmd", text: "you › Build the Stripe checkout endpoint", meta: "0.0s" },
  { kind: "agent", text: "agent › writing src/billing/checkout.py", meta: "0.8s" },
  { kind: "ok", text: "guardian › PreToolUse write_to_file · verdict ALLOW", meta: "2.1ms" },
  { kind: "block", text: "AST shield › 'stripe_fast_checkout_v9' not in stripe 11.4.2 — write blocked", meta: "1.4ms" },
  { kind: "block", text: "secret guard › sk_live_… [value withheld] — approval required", meta: "0.9ms" },
  { kind: "agent", text: "agent › retrying with verified surface: stripe.checkout.Session.create", meta: "6.2s" },
  { kind: "patch", text: "libcst › deterministic patch proposed · checkout.py:41", meta: "human gate" },
  { kind: "ok", text: "sandbox › Syntax OK · Tests OK (14 passed) · Re-scan Verified", meta: "9.8s" },
  { kind: "ok", text: "committed with approval · 0 secrets · 0 invented symbols", meta: "clean" },
];

export const simVerdict = {
  without: [
    { label: "broken imports", value: "1" },
    { label: "live secrets", value: "1" },
    { label: "tests passed", value: "0" },
  ],
  with: [
    { label: "writes blocked", value: "2" },
    { label: "secrets written", value: "0" },
    { label: "tests passed", value: "14" },
  ],
};

/* ------------------------------------------------------------- creator suite */

export const vibeCards = [
  {
    id: "checkpoints",
    title: "Vibe-Checkpoints",
    line: "1-click time travel",
    body: "A shadow snapshot lands before every multi-file agent edit, so a broken run rolls back in under a second.",
    metric: "<1s rollback",
  },
  {
    id: "context",
    title: "Auto-Context Map",
    line: "AGENTS.md · llms.txt",
    body: "Live architecture maps stop agents from duplicating files and inventing paths that never existed.",
    metric: "0 duplicate files",
  },
  {
    id: "byok",
    title: "BYOK Cloud AI",
    line: "Your key, your vault",
    body: "Gemini, OpenAI, Anthropic, OpenRouter or local Ollama — keys live in the OS keychain, never in a config file.",
    metric: "5 providers",
  },
  {
    id: "supply",
    title: "Supply-Chain Radar",
    line: "Bloat & slopsquatting",
    body: "Heavy, unmaintained and duplicate packages get flagged before they are installed, not after the incident.",
    metric: "pre-install",
  },
  {
    id: "ship",
    title: "Ship Ready Audit",
    line: "One click, pre-deploy",
    body: "Checks leaked .env values, missing rate limits and build health before you press deploy.",
    metric: "pre-deploy",
  },
] as const;

/**
 * SHA-256 of every published v1.0.0 asset. Byte-identical to the release's
 * `SHA256SUMS` manifest (562 bytes), so a mismatch here means the site is lying
 * about a binary someone is about to run.
 */
export const checksums: Record<string, string> = {
  "CodeGuard-1.0.0-win-x64.exe": "85a7b31a8257fd060076094e88e8b5657baab430e89158f0226c104ada6695cf",
  "CodeGuard-1.0.0-win-x64.msi": "b10c021a4b7bd694ebda1000b9e57ec23abd935785642ed5752f5363ab702ffb",
  "CodeGuard-1.0.0-aarch64.dmg": "b425c7b0cff11e574ebaa31d83b7a60c4a69a8ab519a4cabf61866b1fa0df45f",
  "CodeGuard-1.0.0-x64.dmg": "291917bce428d130c9b03f9e0347adbfdd02adc8399fb18faace4431d1c4c07b",
  "CodeGuard-1.0.0-x86_64.AppImage": "4a8409fca98f8cb231a664d88675c010a108b020816afdb528d8f8aa2218f975",
  "CodeGuard-1.0.0-amd64.deb": "6d7552c1309a9778a197b3719a8061add7593f0bf1473c208a3bf5ef1bdea3e3",
};
