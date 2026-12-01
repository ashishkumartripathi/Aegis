CodeGuard AI 1.0.0 — the local-first verification layer for AI-written code.

A native app, a CLI and an MCP server that check what your coding agents write before it
reaches the disk. Offline by default: zero execution, zero network calls, human approval
on every patch.

## Downloads

| Platform | Asset |
| --- | --- |
| Windows 10/11 x64 | `CodeGuard-1.0.0-win-x64.exe` (NSIS) · `CodeGuard-1.0.0-win-x64.msi` |
| Linux x64 | `CodeGuard-1.0.0-x86_64.AppImage` · `CodeGuard-1.0.0-amd64.deb` |
| macOS Apple silicon | `CodeGuard-1.0.0-aarch64.dmg` |
| macOS Intel | `CodeGuard-1.0.0-x64.dmg` |

## Verify your download

Every artifact's SHA-256 is listed in `SHA256SUMS` on this release:

```bash
sha256sum -c SHA256SUMS --ignore-missing
# macOS
shasum -a 256 -c SHA256SUMS
```

## What's inside

- **Deterministic protection** — Bandit, Gitleaks, pip-audit and custom AST rules decide
  what a finding is. AI annotates, it never creates, upgrades or dismisses one.
- **Verification pillar** — every import and API claim is checked against the repository's
  own AST symbol index, so hallucinated modules surface as findings.
- **Guardian** — a pre-tool hook that allows, warns, requires approval or blocks, with
  sub-10 ms decisions; a post-tool pass re-runs Protect and Verify incrementally.
- **Verified remediation** — LibCST patches, sandbox validation, and approval gates in the
  desktop app or from a paired phone.
- **Hybrid delivery** — GUI, CLI (`codeguard scan`, `verify`, `audit-github`, `sync`) and an
  MCP server for Cursor, Claude Code and Codex.

## Notes

The installers are **not code-signed**, so Windows SmartScreen and macOS Gatekeeper warn on
first launch (macOS: right-click → Open). The engine runs entirely offline; GitHub
repository auditing is the only feature that makes outbound calls, and it is opt-in.
