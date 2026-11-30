# CodeGuard AI

Local-first, explainable Python security intelligence: deterministic scanners find and
explain the issues, an optional evidence-grounded AI layer adds context, and every
remediation is a reviewed patch that must survive an isolated sandbox before it can touch
your repository.

```bash
codeguard scan ./fixtures/vulnerable_sample          # offline, zero network
codeguard scan ./my-service --fail-on critical       # CI gate
codeguard serve                                      # API + built dashboard
```

---

## Layer 3: the autonomous security engineer

Stage 11 adds a goal-driven agent on top of the scanners, not beside them:

```
understand -> plan -> investigate -> reason -> remediate -> await_approval -> verify
```

* **Six audited tools, no shell.** `run_repository_scan`, `ast_trace_variable_origin`,
  `ast_find_function_callers`, `read_code_window`, `generate_patch_proposal`,
  `verify_and_apply_patch`.
* **Deterministic exploitability.** An f-string SQL query or `shell=True` call is only
  ranked *exploitable* when the argument is traced to an entrypoint
  (`request.args`, `request_data.get`, webhook payloads). A sink fed by a literal is
  reported as `unlikely_false_positive` — the fixture contains both cases on purpose.
* **Policy gate.** Path jail, `max_steps` budget, offline/consent AI checks, and a write
  gate that pauses the run at `awaiting_approval` with `requires_permission=True`.
* **Verification is independent.** Approving a patch re-runs syntax checks, tests and a
  fresh deterministic scan; a patch that does not survive is re-queued, never reported
  as fixed.
* **Health score.** 0–100, derived from severity x exploitability, so a verified fix
  visibly moves the number (demo run: 38 -> 52).

```bash
curl -X POST localhost:8000/api/agent/runs -H 'content-type: application/json' -d '{
  "target_path": "/path/to/repo",
  "goal": "Find critical vulnerabilities, prove exploitability, propose and verify fixes"
}'
```

## Why this exists

Most "AI security tools" ask a model what is vulnerable. That is the wrong authority
model: models hallucinate file paths and line numbers, and they can be talked out of a
finding by a comment in the code they are reading.

CodeGuard inverts it:

| Concern | Authority |
|---|---|
| Is there a vulnerability? | Bandit, Gitleaks (or the built-in secret scanner), pip-audit, custom `ast` rules |
| Where exactly? | AST positions and scanner JSON, never a model |
| What does it mean? | Deterministic explanation templates keyed by rule + CWE |
| Extra context? | Optional AI, grounded in the exact evidence and validated against it |
| Fixing it | LibCST proposal → diff → sandbox validation → explicit human approval |

## The five guarantees

1. **Deterministic authority, optional AI.** AI is off by default (`offline_only=True`,
   `enable_ai=False`). It can annotate a finding, never create one, never change severity,
   and never authorise a patch.
2. **Zero-network offline mode.** With `offline_only=True` no provider object is even
   constructed, so no HTTP client is created. `pip-audit` refuses to run instead of
   silently reporting "no issues". A test blocks `socket.connect` and runs a full scan.
3. **Severity ≠ confidence.** `critical|high|medium|low|info` describes impact;
   `high|medium|low` describes how sure the scanner is about the match. They are separate
   fields everywhere: contracts, API, CLI, UI, reports.
4. **Human-in-the-loop remediation.** A patch proposal never writes to disk. Application
   requires an explicit `{"approved": true}`, a clean sandbox run (syntax → tests →
   independent re-scan), and a file that has not changed since the proposal (SHA-256
   pre-image check).
5. **Threat-model discipline.** No `import`/`exec`/`eval` of scanned code, canonicalised
   paths with null-byte rejection, argv-only subprocess calls (`shell=False`), prompt
   delimiters around untrusted snippets, secret redaction before prompts *and* reports,
   and HTML/JSON escaping of every scanned value.

## Architecture

```
CLI (Typer) ─┐
             ├─> backend/pipeline.py ─> ingestion ─> analysis ─> intelligence ─> SQLite
HTTP (FastAPI)┘                                   (deterministic)  (correlate/explain)
                                                    │
                                                    ├─> ai/ (optional, off by default)
                                                    └─> remediation/ + sandbox/ (approval gated)
```

```
backend/
  schemas/contracts.py     single source of truth (Pydantic v2)
  ingestion/               path validation, single-pass discovery, safe AST parsing
  analysis/                bandit · gitleaks (+ built-in fallback) · pip-audit · custom AST rules
  intelligence/            dedupe/correlate, evidence extraction, deterministic explainer
  agent/                   Layer 3: tool registry, policy gate, planner, evaluator, orchestrator
  ai/                      provider gating, redactor, hardened investigator, output validator
  remediation/             LibCST patch generation, approval state machine, atomic writes
  sandbox/                 temp workspace: apply → syntax → pytest → independent re-scan
  monitoring/profiler.py   wall clock, peak RSS, CPU time, AI request counter
  storage/database.py      SQLite (WAL, parameterized queries only)
  api/                     FastAPI app, routes, JSON/HTML export
  pipeline.py              the only place that knows the order of operations
cli/main.py                scan · history · report · serve · health
frontend/                  React 18 + TypeScript + Tailwind + Recharts dashboard
fixtures/                  labelled vulnerable project + clean false-positive control
tests/                     unit · security · integration (156 tests)
```

## Quick start

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\activate      POSIX: source .venv/bin/activate
pip install -e ".[dev]"

codeguard scan ./fixtures/vulnerable_sample
pytest -q

cd frontend && npm install && npm run build   # then `codeguard serve` serves /app
```

Open <http://127.0.0.1:8000/app> for the dashboard, or run `npm run dev` in `frontend/`
with the Vite proxy pointed at the API (`/api` → `127.0.0.1:8000`).

### Optional: Gitleaks

Secret detection works with zero setup via the built-in regex + Shannon-entropy scanner.
If a `gitleaks` binary is on `PATH` it is used automatically and the fallback becomes the
safety net.

### Optional: AI investigation

```bash
# local Ollama (default model llama3.2), still no data leaves the machine's loopback
export CODEGUARD_OLLAMA_MODEL=llama3.2
codeguard scan ./my-service --online --enable-ai

# external OpenAI-compatible endpoint: requires explicit consent, twice
export CODEGUARD_AI_ENDPOINT=https://api.example.com/v1
export CODEGUARD_AI_API_KEY=...
# POST /api/findings/{id}/investigate  {"external_ai_consent": true}
```

Set `CODEGUARD_OFFLINE_ONLY=1` to force the API to refuse every AI request regardless of
client input.

## CLI

```bash
codeguard scan <path> [--enable-ai] [--online] [--format table|json] [--fail-on high|critical|never] [-o file]
codeguard history [--limit N]
codeguard report <scan_id> [--format html|json] [--output file]
codeguard serve [--host 127.0.0.1] [--port 8000] [--reload]
codeguard health
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` invalid target.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | scanner availability (`?probe_local=true` also pings Ollama) |
| POST | `/api/scans` | run a scan, persist it, return the full report |
| GET | `/api/scans` | scan history summaries |
| GET | `/api/scans/{scan_id}` | full report |
| DELETE | `/api/scans/{scan_id}` | remove a scan |
| POST | `/api/findings/{id}/investigate` | optional AI investigation |
| POST | `/api/findings/{id}/propose-patch` | LibCST proposal (409 when no safe rewrite exists) |
| POST | `/api/patches/{id}/approve` | requires `{"approved": true}`; validates then applies |
| POST | `/api/patches/{id}/reject` | reject a proposal |
| GET | `/api/patches/{id}` | proposal + validation log |
| GET | `/api/scans/{id}/export?format=json\|html` | downloadable report (HTML fully escaped) |
| POST | `/api/agent/runs` | run the 7-phase agent loop (stops at the approval gate) |
| GET | `/api/agent/runs` | run history with health, step and approval counts |
| GET | `/api/agent/runs/{run_id}` | full run state: plan, steps, assessments, patches |
| POST | `/api/agent/runs/{run_id}/approve` | `{"patch_ids": [...]}` → sandbox, re-scan, health |
| POST | `/api/agent/runs/{run_id}/reject` | `{"patch_ids": [...], "reason": "..."}` → accepted risk |

## Data contract

`backend/schemas/contracts.py` is authoritative; `frontend/src/types/contracts.ts` mirrors
it. The scan contract is exactly:

```python
ScanReport(scan_id, target_path, created_at, status, metrics, findings)
UnifiedFinding(finding_id, title, category, source, severity, confidence, description,
               why_it_matters, deterministic_remediation, evidence, ai_investigation, patch_proposal)
```

`finding_id` is a UUID5 over `(scan_id, file, line, category)`: deterministic for a given
scan, unique across scans of the same repository.

## Rules and patch support

| Rule | Category | Patch |
|---|---|---|
| `CG-SQLI` | sql-injection | f-string / `%s` → bound parameters |
| `CG-EXEC` | code-execution | none (no safe rewrite; guidance only) |
| `CG-YAML` | unsafe-deserialization | `yaml.load` → `yaml.safe_load` |
| `CG-PICKLE` | unsafe-deserialization | none (format migration needs a human) |
| `CG-CMDI` | command-injection | `shell=True` → `shell=False` |
| `CG-OSCMD` | command-injection | none (shell semantics differ) |
| `CG-WEAKHASH` | weak-crypto | `md5`/`sha1` → `sha256` |
| `CG-RANDOM` | insecure-random | none (`secrets.*` rewrite is context-specific) |
| `CG-SECRET` | hardcoded-secret | literal → `os.environ.get(...)` + `import os` |
| `CG-TLS` | insecure-transport | none (fix the trust store) |

Bandit ids (`B506`, `B303`, `B324`, `B602`, `B605`, `B608`, `B105`, `B107`) are supported
for the same rewrites so a Bandit-sourced finding is still fixable.

Unsupported rules return `409` with the reason instead of inventing a diff.

## Sandbox validation

`POST /api/patches/{id}/approve` performs, in a `TemporaryDirectory`:

1. path containment check and an in-memory diff apply (strict context matching),
2. `ast.parse` **and** `libcst.parse_module` on the result,
3. `pytest` in the isolated copy when the project has tests (skipped and labelled when not),
4. an independent deterministic re-scan proving the finding is gone and no new finding
   appeared,
5. only then an atomic write (`os.replace`) with a `.codeguard.bak` backup beside the file.

Any failure leaves the file untouched and records `validation_failed` plus per-stage logs.

## Tests

```bash
pytest -q          # 156 passed: unit + security + integration
pytest --cov=backend --cov=cli tests
```

The suite covers: AST rule precision/recall, dedupe and correlation, redaction, patch
generation and diff application, profiler measurements, path traversal and null bytes,
zero-network enforcement, unapproved/stale/rejected patch safety, HTML XSS escaping, the
full scan → persist → API → propose → approve → re-scan loop, and a prompt-injection
fixture that must not change a single finding.

## Performance

Measured on the fixtures (3 files, 105 LOC): ~0.4 s, well under 60 MB RSS. The design
targets (<15 s for 10k LOC, <120 s for 100k LOC, <1 GB RSS) is met by single-pass
discovery, a 2 MB per-file cap, bounded snippets, and running external scanners as
subprocesses rather than in-process.

## Deliberate non-goals

No PostgreSQL, Redis, Celery, Kubernetes or agent frameworks. SQLite, one process, one
bounded cache-free pipeline. A security tool you cannot read end to end is a liability.

## License

MIT.
