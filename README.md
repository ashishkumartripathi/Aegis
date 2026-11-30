<div align="center">

# CodeGuard AI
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

AI coding agents (**OpenAI Codex**, **Google Antigravity**, **Claude Code**) accelerate feature development—but high-speed code generation introduces critical blind spots:
- Introducing SQL injection, command injection (`shell=True`), path traversal, or unsafe deserialization flaws
- Hardcoding API keys, tokens, and cloud credentials directly into source files
- **Hallucinating** modules, classes, methods, or third-party dependencies that do not exist in the repository
- Marking tasks complete without deterministic, isolated verification

**CodeGuard AI does not replace AI coding agents—it operates alongside them as an independent verification authority.** While coding agents build features, CodeGuard continuously inspects proposed tool actions and file modifications using deterministic static analysis, AST symbol resolution, taint tracing, and isolated sandbox execution.

![CodeGuard AI Live Codex Verification](docs/codex-live-guardian.png)
*(Closed-loop verification in action: OpenAI Codex writes a file containing a hardcoded credential and a nonexistent module import; CodeGuard AI catches both findings in milliseconds, guides Codex to remediate, and verifies the clean file.)*

---

## Core Pillars: Protect · Verify · Improve

| Pillar | Capability | Technical Implementation |
| :--- | :--- | :--- |
| **Protect** | Detects real vulnerabilities, proves exploitability, and generates sandbox-verified fixes | Combines **Bandit**, **Gitleaks**, **pip-audit**, and **Custom AST rules** with multi-hop variable taint and caller tracing. Proposes formatting-preserving **LibCST** diffs gated behind human approval and validated in an isolated sandbox (`ast.parse` + `pytest` + independent re-scan). |
| **Verify** | Catches AI hallucinations and unverified repository references | Parses repository `.py` files via Python `ast` (zero code execution) into a deterministic symbol index of classes, functions, methods, and declared dependencies—flagging fabricated imports and missing attributes in milliseconds. |
| **Improve** | Learns from human-verified developer feedback without self-poisoning | Stores explicit developer verdicts (`Confirm issue`, `Confirm hallucination`, `False positive`) keyed by location-free AST fingerprints in **SQLite** to calibrate confidence scores and export labeled `JSONL` datasets. |
| **Live Guardian** | Supervises external coding agents in real time (`PreToolUse` & `PostToolUse`) | Lightweight CLI/HTTP hooks (`codeguard hook pre-tool \| post-tool`) intercept secrets or risky actions before disk writes and stream live verification decisions into the dashboard. |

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
```

---

## Quickstart

### 1. Clone & Install Backend Dependencies
```bash
git clone [https://github.com/ashishkumartripathi/CodeGuard-AI.git](https://github.com/ashishkumartripathi/CodeGuard-AI.git)
cd CodeGuard-AI

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
pip install -e . --no-build-isolation --no-deps
```

### 2. Build the Frontend & Launch the Server
```bash
cd frontend
npm install
npm run build
cd ..

uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000/app/`** in your browser to access the 4-view dashboard (**Security Dashboard**, **Agent Activity**, **Remediation**, and **Security Report**).

---

## CLI & Live Coding-Agent Integration

### Standalone CLI Usage
```bash
# Run deterministic security + hallucination scan
codeguard scan ./target-repo --fail-on high

# Run repository-grounded AST hallucination verification
codeguard verify ./target-repo

# Export standalone JSON or HTML audit reports
codeguard report --scan-id <SCAN_ID> --format html
```

### Real-Time Guardian Hooks (OpenAI Codex / Antigravity / Claude Code)
Wire CodeGuard's `PreToolUse` and `PostToolUse` hooks (`integrations/antigravity/hooks.json`, `integrations/claude-code/settings.json`) into your AI coding agent:

```bash
# Pre-action secret & dangerous command inspection (<2ms)
echo '{"tool_name":"Write","tool_input":{"file_path":"app.py","content":"API_KEY=\"sk_live_...\""}}' \
  | codeguard hook pre-tool --agent codex

# Post-change Protect + Verify inspection
echo '{"tool_name":"Write","tool_input":{"file_path":"app.py"}}' \
  | codeguard hook post-tool --agent codex
```

---

## Verification & Testing

- **230 Passing Automated Tests:** Full test suite covering AST taint tracing, symbol hallucination detection, sandbox patch verification, policy guardrails, feedback calibration, and Guardian hooks (`pytest -q`).
- **Self-Dogfooding:** Continuously validated against its own repository (`codeguard scan .`) with strict human approval enforced on all file modifications.
- **100% Local-First Privacy:** Runs completely offline without sending source code to external cloud services; secret values are automatically masked in all logs, API payloads, and UI streams.
