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
    "aegis": {
      "command": "aegis",
      "args": ["mcp"],
      "env": { "AEGIS_ROOT": "\${workspaceFolder}" }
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
    code: `claude mcp add aegis -- aegis mcp

# optional: wire the runtime guardrail hooks
aegis hook install --agent claude-code`,
    hint: "Two commands: the MCP server for tools, the hooks for pre-write interception.",
  },
  {
    id: "codex",
    label: "Codex",
    kicker: "OpenAI Codex",
    filename: "~/.codex/config.toml",
    language: "bash",
    code: `[mcp_servers.aegis]
command = "aegis"
args = ["mcp"]

[hooks.pre_tool]
command = "aegis hook pre-tool --agent codex"`,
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
    "aegis": {
      "command": "aegis",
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
    code: `aegis init          # index the repo, write policy
aegis scan .        # protect + verify, full report
aegis checkpoint    # snapshot before a multi-file agent run
aegis mcp           # speak MCP over stdio`,
    hint: "Everything the app does, available as a scriptable pipe.",
  },
];

export const cliInstall = {
  winget: "winget install Aegis.CLI",
  brew: "brew install aegis/tap/aegis",
  pipx: "pipx install aegis",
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
  /** "shipped" is a real release asset; "preview" is source-only in the repo. */
  status: "shipped" | "preview";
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
  "https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1";

/** Where a download card should point: store page, release asset, or local file. */
export function installerHref(item: Installer): string {
  return item.url ?? `/downloads/${item.filename}`;
}

export const release = {
  version: "v1.0.1",
  channel: "stable",
  date: "December 2026",
  /** Multi-platform manifest attached to the same release. */
  checksumsUrl: `${RELEASE_BASE}/SHA256SUMS`,
  releaseUrl: "https://github.com/ashishkumartripathi/Aegis/releases/tag/v1.0.1",
};

export const installers: Installer[] = [
  {
    id: "windows",
    os: "Windows",
    arch: "10 / 11 · x64",
    formats: [".exe", ".msi"],
    size: "41.4 / 42.1 MB",
    filename: "Aegis-1.0.1-win-x64.exe",
    url: `${RELEASE_BASE}/Aegis-1.0.1-win-x64.exe`,
    cta: "Download for Windows",
    status: "shipped",
    features: ["System Tray Guardian", "Offline folder audits", "Native keychain vault"],
  },
  {
    id: "macos",
    os: "macOS",
    arch: "Apple Silicon · Intel build attached",
    formats: [".dmg"],
    size: "36.5 / 34.9 MB",
    filename: "Aegis-1.0.1-aarch64.dmg",
    url: `${RELEASE_BASE}/Aegis-1.0.1-aarch64.dmg`,
    cta: "Download for macOS",
    status: "shipped",
    features: ["Native arm64 + x64 dmg", "Keychain integration", "Menu bar guardian"],
  },
  {
    id: "linux",
    os: "Linux",
    arch: "Ubuntu · Debian · Fedora · Arch",
    formats: [".AppImage", ".deb"],
    size: "133.5 / 55.0 MB",
    filename: "Aegis-1.0.1-x86_64.AppImage",
    url: `${RELEASE_BASE}/Aegis-1.0.1-x86_64.AppImage`,
    cta: "Download for Linux",
    status: "shipped",
    features: ["AppImage + .deb", "systemd socket", "Headless MCP server"],
  },
  {
    // Not published to any store yet: the Tauri mobile target builds from source
    // only, so the card links there instead of pretending an App Store listing
    // exists. A store button here would be a dead link the moment someone taps it.
    id: "ios",
    os: "iOS",
    arch: "iPhone & iPad · 17+",
    formats: ["Swift source"],
    size: "Coming soon",
    filename: "Mobile companion — iOS",
    url: "https://github.com/ashishkumartripathi/Aegis/tree/main/desktop/src-tauri",
    cta: "Mobile companion (source)",
    status: "preview",
    features: ["Remote approval gate", "Live diff review", "Cross-device sync"],
  },
  {
    id: "android",
    os: "Android",
    arch: "Android 12+",
    formats: ["Kotlin source"],
    size: "Coming soon",
    filename: "Mobile companion — Android",
    url: "https://github.com/ashishkumartripathi/Aegis/tree/main/desktop/src-tauri",
    cta: "Mobile companion (source)",
    status: "preview",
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
      "Paste a repository URL and Aegis clones it, maps the architecture to AGENTS.md, verifies every import and returns a full report.",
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
 * SHA-256 of every published asset, keyed by exact filename. Byte-identical to
 * the release's `SHA256SUMS` manifest, so a mismatch here means the site is
 * lying about a binary someone is about to run.
 *
 * Empty until the v1.0.1 release publishes and its manifest is synced. Shipping
 * a v1.0.0 digest under a v1.0.1 filename would be worse than showing no digest:
 * the card would assert a hash that nobody can reproduce from the download.
 */
export const checksums: Record<string, string> = {
  "Aegis-1.0.1-aarch64.dmg":
    "ac32f0cb0724b3e01925166414e16a779680a8ba54a946acd21a31f4b49aca9c",
  "Aegis-1.0.1-amd64.deb":
    "fd1294aa78ec28eb9119efbeade0bafefb4cf04a6b072087fe9a7fc66af66374",
  "Aegis-1.0.1-win-x64.exe":
    "1b7cce440bf71716af0b632effa2ccaf49541bf31b50c88ac391221a0c034b91",
  "Aegis-1.0.1-win-x64.msi":
    "8149ee2cafddc609f9f76610804dd5a19763b852396afc3957a5dbd0f4d4a5c9",
  "Aegis-1.0.1-x64.dmg":
    "e03a12a19dc0c16aab5d9899e0458a519613de66ce9d5f0a810ce9b81ccc27cc",
  "Aegis-1.0.1-x86_64.AppImage":
    "e44406181d26a0f35d064cc4bcf8351ddfef30915aedc7f84a9ece3d45c29f8d",
};
