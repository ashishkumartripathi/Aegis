<div align="center">

# 🛡️ CodeGuard AI
### Independent Security & Reliability Guardian for AI-Powered Software Development

**"Let AI build. Let CodeGuard verify."**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-0B2559?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React + TypeScript](https://img.shields.io/badge/React-TypeScript-1D4ED8?style=for-the-badge&logo=react&logoColor=white)](https://react.dev/)
[![Tests](https://img.shields.io/badge/Tests-230%20Passing-16A34A?style=for-the-badge)](#verification--testing)
[![Local-First](https://img.shields.io/badge/Privacy-100%25%20Local--First-F58220?style=for-the-badge)](#architecture)

</div>

---

## Why CodeGuard AI?

AI coding agents (**OpenAI Codex**, **Google Antigravity**, **Claude Code**) write software faster than ever—but speed introduces silent risks:
- Generating SQL injection, command injection (`shell=True`), or unsafe deserialization flaws
- Committing hardcoded API keys and cloud credentials
- **Hallucinating** functions, classes, or third-party packages that do not exist in the repository
- Claiming tasks are complete without independent verification

**CodeGuard AI does not replace coding agents—it works alongside them as an independent verification authority.** While your coding agent focuses on building features, CodeGuard continuously inspects proposed actions and actual file changes using deterministic static analysis, AST symbol resolution, and isolated sandbox testing.

![CodeGuard AI Live Codex Verification](docs/codex-live-guardian.png)
*(Live closed-loop verification: OpenAI Codex writes a file with a hardcoded key and a nonexistent import; CodeGuard AI catches both in milliseconds, guides Codex to remediate, and verifies the clean file.)*

---

## Core Capabilities: Protect · Verify · Improve

| Pillar | What It Does | How It Works Under the Hood |
| :--- | :--- | :--- |
| **🛡️ Protect** | Finds real security flaws, proves exploitability, and generates verified fixes | Combines **Bandit**, **Gitleaks**, **pip-audit**, and **Custom AST rules** with multi-hop variable taint & caller tracing. Proposes formatting-preserving **LibCST** diffs gated behind human approval and validated in an isolated sandbox (`ast.parse` + `pytest` + independent re-scan). |
| **🔍 Verify** | Detects AI hallucinations and unverified repository references | Parses repository `.py` files via Python `ast` (zero code execution) into a symbol index of classes, functions, methods, and declared dependencies—catching invented imports like `from database import UserAuthenticationManager` in milliseconds. |
| **🧠 Improve** | Learns from human-verified developer feedback without self-poisoning | Stores explicit developer verdicts (`Confirm issue`, `Confirm hallucination`, `False positive`) keyed by location-free AST fingerprints in **SQLite** to calibrate future confidence scores and export labeled `JSONL` datasets. |
| **⚡ Live Guardian** | Monitors external coding agents in real time (`PreToolUse` & `PostToolUse`) | Lightweight CLI/HTTP hooks (`codeguard hook pre-tool \| post-tool`) intercept secrets or dangerous commands before they hit disk and stream live verification events to the dashboard. |

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    AI Coding Agents (Codex · Antigravity · Claude)      │
└───────────────────┬─────────────────────────────────┬───────────────────┘
                    │ PreToolUse (<2ms)               │ PostToolUse
                    ▼                                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                        CodeGuard AI Guardian Engine                     │
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────┐  │
│  │   PROTECT ENGINE    │  │    VERIFY ENGINE    │  │ IMPROVE ENGINE  │  │
│  │ • Custom AST Rules  │  │ • AST Symbol Index  │  │ • SQLite Store  │  │
│  │ • Bandit / Gitleaks │  │ • Stdlib & Manifest │  │ • Confidence    │  │
│  │ • Taint/Caller Flow │  │   Cross-Checker     │  │   Calibration   │  │
│  └──────────┬──────────┘  └──────────┬──────────┘  └────────┬────────┘  │
│             └────────────────────────┼──────────────────────┘           │
│                                      ▼                                  │
│         Autonomous Agent Runtime · PolicyEngine · Sandbox Verifier      │
│             (Strict Human Approval Gate Before Any Disk Write)          │
└──────────────────────────────────────┬──────────────────────────────────┘
                                       ▼
          4-View Dashboard (Security · Activity · Remediation · Report)
