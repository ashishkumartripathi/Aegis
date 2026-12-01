# CodeGuard AI

**Let AI build. Let CodeGuard verify.**

CodeGuard AI is a local-first security, reliability, and governance layer for autonomous coding agents (**OpenAI Codex**, **Claude Code**, and **Google Antigravity**). It intercepts agent tool calls in **under 3 milliseconds** to prevent leaked credentials, hallucinated packages, and unverified code changes before they ever reach Git.

---

## Why Teams Adopt CodeGuard AI

AI coding agents accelerate development by 10x, but recent 2026 audits show **91.5%** of AI-built applications ship with vulnerabilities caused by hallucinations, missing security context, or hardcoded secrets. Asking an AI agent to review its own output fails because it shares the exact same blind spots.

* **30-Second Developer Onboarding:** Install once globally and attach to Codex, Claude Code, and Antigravity automatically with zero workflow disruption.
* **Sub-3ms Real-Time Protection:** Blocks dangerous shell commands (PreToolUse) and flags leaked keys or fake packages (PostToolUse) mid-loop so the agent self-corrects before committing.
* **Zero-Execution Hallucination Prevention:** Verifies every import and function call against a static Python AST map of your repo, stdlib, and declared dependencies before pip install.
* **Sandbox-Proven Auto-Remediation:** Generates formatting-preserving LibCST patches proven in an isolated sandbox (Syntax OK, Tests OK, Re-scan Verified) behind a human approval gate.
* **100% Local-First Privacy & Audit Trails:** Proprietary source code never leaves the developer's laptop, secrets are automatically redacted, and teams get one-click HTML and JSON compliance reports.

---

## 30-Second Quickstart

    pip install -e .
    codeguard init
    codeguard scan . --fail-on critical
    uvicorn backend.api.main:app --host 127.0.0.1 --port 8000

---

## Team Governance (.codeguard.yaml)

Engineering leads commit .codeguard.yaml to the repository root to standardize guardrails across every developer's local AI agent and CI/CD pipeline:

* **Policy Enforcement:** Configure which severities block execution vs. warn.
* **Internal Package Allowlists:** Register private company SDKs alongside pyproject.toml and requirements.txt.
* **Human-Gated Writes:** Guarantee no automated patch touches disk without sandbox verification and explicit developer sign-off.

---

## Product Roadmap & Business Model

| Tier | Target User | Key Capabilities |
| :--- | :--- | :--- |
| **Community (Free / Open-Source)** | Individual Developers | Local CLI, <3ms Codex/Claude/Antigravity hooks, Python AST verifier, local console. |
| **Team Pro ( / dev / month)** | AI-Native Startups (10-200 devs) | Shared .codeguard.yaml policy sync, PR/CI status checks, private package allowlists, team audit exports. |
| **Enterprise (Custom / Self-Hosted)** | Regulated Org (Fintech / Health) | Air-gapped deployment, SSO/RBAC, SOC2/HIPAA compliance trails, multi-language Tree-sitter support. |

---

## Verification & Quality

* **230 Automated Tests:** Full pytest coverage across AST rules, taint tracing, hallucination verification, sandbox validation, and hook latency.
* **CI/CD Ready:** Includes .github/workflows/ci.yml and multi-stage Dockerfile / docker-compose.yml.