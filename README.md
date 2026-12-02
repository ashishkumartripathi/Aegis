<div align="center">

<h1 align="center">
  <img src="docs/assets/aegis-banner.svg" alt="Aegis — Let AI build. Let Aegis verify." width="1200" />
</h1>

**Local-first security, hallucination prevention, and sandboxed patch governance for autonomous coding agents.**

[![Aegis CI](https://img.shields.io/github/actions/workflow/status/ashishkumartripathi/Aegis/ci.yml?branch=main&style=for-the-badge&label=Aegis%20CI)](https://github.com/ashishkumartripathi/Aegis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ashishkumartripathi/Aegis?style=for-the-badge&label=Release)](https://github.com/ashishkumartripathi/Aegis/releases/tag/v1.0.1)
![Tests](https://img.shields.io/badge/Tests-382%20Passing-2ea043?style=for-the-badge)
![Latency](https://img.shields.io/badge/Latency-%3C3ms-8ab824?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-3b7dd8?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)

**[Live 3D Website](https://aegis.ashishforaiml.workers.dev)** • **[Download Desktop App (v1.0.1)](https://github.com/ashishkumartripathi/Aegis/releases/tag/v1.0.1)** • **[Quickstart](#-30-second-quickstart)** • **[Architecture](#-architecture)**

<img src="docs/assets/aegis-preview.png" alt="Aegis Guardian Console — dashboard after scanning a repository" width="1280" />

</div>

Aegis is a local-first security, reliability, and governance platform for autonomous
coding agents (**OpenAI Codex**, **Claude Code**, **Google Antigravity**). It intercepts
agent tool calls in **under 3 milliseconds** to block risky shell execution, prevent
leaked credentials, catch hallucinated packages, and validate sandbox-tested patches
before code ever reaches Git.

---

## ⚡ 30-Second Quickstart

```bash
# 1. Install Aegis
pip install "git+https://github.com/ashishkumartripathi/Aegis.git"

# 2. Initialize team policy (.aegis.yaml) & coding-agent hooks
aegis init

# 3. Serve Aegis to your coding agent over MCP (stdio)
aegis mcp
```

From there, the same binary covers the rest of the loop:

```bash
aegis scan . --fail-on critical   # deterministic security & hallucination scan
aegis verify .                    # check every import against the AST symbol index
aegis serve                       # FastAPI backend + React Guardian Console on :8000
```

> [!NOTE]
> **Why not `pip install aegis-ai`?** That PyPI name belongs to an unrelated
> Red Hat project, so the command would install someone else's software. Install
> from this repository until we publish under a name we control. From a checkout,
> `pip install -e ".[dev]"` is equivalent and adds the test toolchain.

---

## 🛡 Why Aegis

| | |
|:---|:---|
| **⚡ Sub-3ms Agent Interception**<br/>Hooks every `PreToolUse` / `PostToolUse` call and fails closed on dangerous shell payloads before the agent can execute them. | **🔍 Zero-Execution Hallucination Verifier**<br/>Resolves every import and symbol against a local AST index of your repository, the standard library, and `pyproject.toml` — so slopsquatting dies before `pip install`. |
| **🧪 Sandbox-Proven LibCST Patches**<br/>Generates formatting-preserving AST fixes, then proves them in an isolated sandbox (`Syntax OK` → `Tests OK` → `Re-scan clean`) before anyone approves them. | **🔒 100% Local-First + Cross-Device Sync**<br/>Source never leaves the machine; paired phones get encrypted delta sync and remote approval gates, and offline mode makes zero outbound calls. |

---

## 🏛 Architecture

| Layer | Implementation | Key Capabilities |
| :--- | :--- | :--- |
| **Static Analysis & Taint Engine** | Custom Python AST rules, `Bandit`, `Gitleaks` patterns | Zero-execution detection of `CWE-89`, `CWE-78`, hardcoded secrets and unsafe deserialization, with cross-function reachability tracing. |
| **Hallucination Verifier** | Local AST symbol index (`backend/verifier/`) | Cross-checks imports and symbol references against local modules, stdlib and declared manifests in milliseconds. |
| **Safe Patch Remediation** | `LibCST` + isolated sandbox (`backend/remediation/`, `backend/sandbox/`) | Formatting-preserving fixes verified by syntax compilation, `pytest` and a clean re-scan prior to human approval. |
| **Agent Hook Runtime** | Typer CLI (`aegis hook pre-tool / post-tool`) | Sub-3ms stdin/stdout JSON decision protocol with fail-closed safety and secret redaction. |
| **Configuration & Storage** | Pydantic `BaseSettings` + SQLite + `Alembic` | Typed `AEGIS_*` configuration and versioned schema migrations (`migrations/`). |
| **Web Console & API** | `FastAPI` + `React` (TypeScript, Vite, Tailwind) | Live Guardian Stream, security dashboard, patch approval workflow and `HTML` / `JSON` report exports. |
| **Cross-Device Sync** | Fernet workspace key + append-only journal (`backend/sync/`) | Pairing QR, delta push/pull, last-write-wins conflicts and remote approvals from the mobile companion. |

---

## 💻 Desktop Downloads — v1.0.1

The native shell bundles the engine as a sidecar and runs the Guardian Console in a
system-tray window: closing the window keeps protection running, quitting stops the
engine, and the sidecar watches the host PID so a forced kill cannot orphan it.

| Platform | Installer | Size |
| :--- | :--- | ---: |
| ![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-0078d6?style=flat-square&logo=windows&logoColor=white) | [`Aegis-1.0.1-win-x64.exe`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-win-x64.exe) · NSIS | 41.4 MB |
| ![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-0078d6?style=flat-square&logo=windows&logoColor=white) | [`Aegis-1.0.1-win-x64.msi`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-win-x64.msi) · MSI | 42.1 MB |
| ![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon-000000?style=flat-square&logo=apple&logoColor=white) | [`Aegis-1.0.1-aarch64.dmg`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-aarch64.dmg) | 36.5 MB |
| ![macOS](https://img.shields.io/badge/macOS-Intel-000000?style=flat-square&logo=apple&logoColor=white) | [`Aegis-1.0.1-x64.dmg`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-x64.dmg) | 34.9 MB |
| ![Linux](https://img.shields.io/badge/Linux-x64-FCC624?style=flat-square&logo=linux&logoColor=black) | [`Aegis-1.0.1-x86_64.AppImage`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-x86_64.AppImage) | 133.5 MB |
| ![Linux](https://img.shields.io/badge/Linux-Debian%20%2F%20Ubuntu-FCC624?style=flat-square&logo=linux&logoColor=black) | [`Aegis-1.0.1-amd64.deb`](https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/Aegis-1.0.1-amd64.deb) | 55.0 MB |

Artifacts are unsigned, so the OS will warn on first launch.

<details>
<summary><b>Verify SHA-256 checksums</b></summary>

Every release publishes a manifest generated by CI from the uploaded artifacts
(`sha256sum -c` is run before the release is published):

```bash
curl -LO https://github.com/ashishkumartripathi/Aegis/releases/download/v1.0.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

The same digests are printed on the [website download page](https://aegis.ashishforaiml.workers.dev/#download).

</details>

---

## ⚙️ Governance (`aegis.yaml`)

<details>
<summary><b>Full reference configuration</b></summary>

Engineering leads commit `.aegis.yaml` to the repository root so every developer's
local AI agent and CI pipeline enforces the same guardrails:

```yaml
version: 1
project:
  name: default-workspace
  mode: enforce # enforce | monitor

guardrails:
  block_severities:
    - critical
  warn_severities:
    - high
  require_human_approval_for_patches: true
  redact_secrets_in_logs: true

verification:
  block_unverified_packages: true
  block_hallucinated_symbols: true
  allowed_internal_packages: []
```

</details>

<details>
<summary><b>Docker Compose deployment</b></summary>

```bash
cp .env.example .env
docker compose up --build
```

</details>

<details>
<summary><b>Team &amp; Enterprise tiers</b></summary>

| Tier | Target user | Key capabilities |
| :--- | :--- | :--- |
| **Community** (free, open source) | Individual developers | Local CLI, `<3ms` Codex / Claude Code / Antigravity hooks, AST verifier, sandbox patcher, local console. |
| **Team Pro** (\$19 / dev / month) | AI-native startups (10–200 devs) | Shared `.aegis.yaml` policy sync, PR/CI status checks, private package allowlists, team audit exports. |
| **Enterprise** (custom, self-hosted) | Regulated organisations | Air-gapped deployment, SSO/RBAC, SOC2/HIPAA trails, multi-language Tree-sitter support (TS / Java / C++). |

</details>

---

## 🧪 Testing & CI

* **382 automated tests** — AST rules, taint tracing, symbol resolution, hook latency, path-traversal protection, patch safety, device sync.
* **Every push runs** dependency installation, the React production build, `pytest`, and `aegis scan` self-verification via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
* **Releases are built by CI**, not by hand: [`release-desktop.yml`](.github/workflows/release-desktop.yml) freezes a per-platform sidecar, builds the installers, and publishes `SHA256SUMS` alongside them.

---

## 📄 License

Released under the [MIT License](LICENSE).

<div align="center">

**[Website](https://aegis.ashishforaiml.workers.dev)** · **[Releases](https://github.com/ashishkumartripathi/Aegis/releases)** · **[Report an issue](https://github.com/ashishkumartripathi/Aegis/issues)**

</div>
