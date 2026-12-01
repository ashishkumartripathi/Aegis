# CodeGuard AI

**Let AI build. Let CodeGuard verify.**

[![CodeGuard AI CI](https://github.com/ashishkumartripathi/CodeGuard-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/ashishkumartripathi/CodeGuard-AI/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)
![Tests: 230+ Passing](https://img.shields.io/badge/Tests-230%2B%20Passing-brightgreen.svg)

CodeGuard AI is a local-first security, reliability, and governance platform for autonomous coding agents (**OpenAI Codex**, **Claude Code**, and **Google Antigravity**). It intercepts agent tool calls in **under 3 milliseconds** to block risky shell execution, prevent leaked credentials, catch hallucinated packages, and validate sandbox-tested patches before code ever reaches Git.

---

## Why Teams Adopt CodeGuard AI

Autonomous coding agents accelerate development by 10x, yet recent 2026 audits show **91.5%** of AI-built applications ship with security vulnerabilities caused by missing context, hardcoded secrets, or hallucinated packages. Asking an AI agent to audit its own code fails because it shares the exact same blind spots.

CodeGuard AI closes that gap without slowing developers down:

* **30-Second Developer Onboarding (`codeguard init`):** Initialize a workspace policy and attach `PreToolUse` / `PostToolUse` hooks for Codex, Claude Code, and Antigravity in one command.
* **Sub-3ms Real-Time Agent Interception:** Blocks dangerous shell payloads before execution and flags leaked API keys or unverified imports mid-loop so the agent self-corrects automatically.
* **Zero-Execution Hallucination Prevention:** Verifies every import and symbol against a static Python AST symbol index of your repository, standard library, and `pyproject.toml` dependencies—stopping slopsquatting before `pip install`.
* **Sandbox-Proven Auto-Remediation (`LibCST`):** Generates formatting-preserving AST patches validated inside an isolated sandbox (*Syntax OK*, *Tests OK*, *Re-scan Verified*) gated behind explicit human approval.
* **100% Local-First Privacy & Compliance Trails:** Proprietary source code never leaves the developer's machine, secrets are masked in logs, and teams can export one-click `HTML` and `JSON` audit reports.

---

## 30-Second Quickstart

### Local CLI & Guardian Console

```bash
# 1. Install CodeGuard AI
pip install -e .

# 2. Initialize team policy (.codeguard.yaml) & coding-agent hooks
codeguard init

# 3. Run a deterministic security & hallucination scan
codeguard scan . --fail-on critical

# 4. Verify all imports against your repository AST symbol index
codeguard verify .

# 5. Launch the local FastAPI backend & React Guardian Console
codeguard serve --host 127.0.0.1 --port 8000
```

### Docker Compose Deployment

```bash
cp .env.example .env
docker compose up --build
```

---

## Architecture & Production Readiness

| Layer | Implementation | Key Capabilities |
| :--- | :--- | :--- |
| **Static Analysis & Taint Engine** | Custom Python AST rules, `Bandit`, `Gitleaks` patterns | Zero-execution vulnerability detection (`CWE-89`, `CWE-78`, hardcoded secrets, unsafe deserialization) and cross-function reachability tracing. |
| **Hallucination Verifier** | Local Python AST Symbol Index (`backend/verifier/`) | Cross-checks imports and symbol references against local modules, stdlib, and declared manifests in milliseconds. |
| **Safe Patch Remediation** | `LibCST` + Isolated Sandbox (`backend/remediation/`, `backend/sandbox/`) | Formatting-preserving code fixes verified via syntax compilation, `pytest`, and clean re-scans prior to human approval. |
| **Agent Hook Runtime** | Typer CLI (`codeguard hook pre-tool / post-tool`) | Sub-3ms stdin/stdout JSON decision protocol with fail-closed safety and secret redaction. |
| **Configuration & Storage** | Pydantic `BaseSettings` (`backend/config.py`) + SQLite + `Alembic` | Typed environment configuration (`CODEGUARD_*`) and versioned batch schema migrations (`migrations/`). |
| **Web Console & API** | `FastAPI` + `React` (TypeScript, Vite, Tailwind) | Live Guardian Stream, Security Dashboard, patch approval workflow, and `HTML`/`JSON` report exports. |

---

## Team Governance (`.codeguard.yaml`)

Engineering leads commit `.codeguard.yaml` to the repository root so every developer's local AI agent and CI/CD pipeline enforces consistent guardrails:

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

---

## Product Roadmap & Business Model

| Tier | Target User | Key Capabilities |
| :--- | :--- | :--- |
| **Community (Free / Open-Source)** | Individual Developers | Local CLI, `<3ms` Codex/Claude/Antigravity hooks, Python AST verifier, sandbox patcher, local web console. |
| **Team Pro ($19 / dev / month)** | AI-Native Startups (10–200 devs) | Shared `.codeguard.yaml` policy sync, PR/CI status checks, private internal package allowlists, team audit exports. |
| **Enterprise (Custom / Self-Hosted)** | Regulated Orgs (Fintech / Health) | Air-gapped deployment, SSO/RBAC, SOC2/HIPAA compliance trails, multi-language Tree-sitter support (TS/Java/C++). |

---

## Testing & CI/CD

* **230+ Automated Tests:** Full `pytest` suite covering AST rules, taint tracing, symbol resolution, hook latency, path traversal protection, and patch safety.
* **Automated CI Pipeline:** Every push and pull request runs dependency installation, React production builds, `pytest`, and `codeguard scan` self-verification via `.github/workflows/ci.yml`.

---

## License

Released under the [MIT License](LICENSE).
