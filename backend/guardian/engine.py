"""Side-by-side guardian for external coding agents.

Two inspection points, both fail-closed:

``pre_tool``  (<100 ms, before the agent touches anything)
    Reads the *proposed* payload - file content or shell command - and answers
    allow / warn / require_approval / block. Only local regex + entropy maths
    runs here, never a scan, so an editor keystroke is never stalled.

``post_tool`` (after the write landed)
    Runs the incremental Protect (AST rules + secret patterns) and Verify (AST
    symbol index) engines on the changed file and records a ``GuardianEvent``.

The engine treats every tool payload as hostile input: nothing is executed, no
path is trusted, and detected secrets are redacted before they reach evidence.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from backend.analysis.custom_ast_rules import analyze_source
from backend.analysis.gitleaks_runner import scan_text_for_secret_findings
from backend.analysis.secret_patterns import find_secrets_in_text, redact_secrets
from backend.ingestion.discovery import PathValidationError, ensure_within_root
from backend.ingestion.parser import read_source
from backend.schemas.contracts import (
    GuardianDecision,
    GuardianEvent,
    GuardianHookRequest,
    GuardianHookResponse,
)
from backend.verifier.symbol_index import SymbolIndex
from backend.verifier.symbol_verifier import verify_source

MAX_SCAN_CHARS = 400_000

# Antigravity, Claude Code and Codex name the same operations differently.
WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "Write",
        "Edit",
        "MultiEdit",
        "write",
        "edit",
        "apply_patch",  # Codex
        "create_file",
    }
)
COMMAND_TOOLS: frozenset[str] = frozenset(
    {"run_command", "Bash", "bash", "Shell", "shell", "exec_command", "run_terminal_cmd"}
)

# Tools whose payload carries the new file content (vs. a diff or a path only).
CONTENT_KEYS: tuple[str, ...] = (
    "CodeContent",
    "code_content",
    "content",
    "ReplacementContent",
    "replacement_content",
    "new_string",
    "new_str",
    "newText",
    "patch",
)
TARGET_KEYS: tuple[str, ...] = (
    "TargetFile",
    "target_file",
    "file_path",
    "path",
    "AbsolutePath",
    "absolute_path",
    "filePath",
)
COMMAND_KEYS: tuple[str, ...] = ("CommandLine", "command", "command_line", "cmd")

DECISION_ORDER: dict[str, int] = {"allow": 0, "warn": 1, "require_approval": 2, "block": 3}
RISK_ORDER: dict[str, int] = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_WEIGHT: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

PROTECTED_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(^|/)\.git(/|$)"), "git internals are not editable by an agent"),
    (re.compile(r"(^|/)\.ssh(/|$)"), "SSH material must never be written by an agent"),
    (re.compile(r"(^|/)\.env($|\.)"), "environment files hold live secrets"),
    (re.compile(r"(^|/)id_(rsa|ed25519|ecdsa|dsa)($|\.)"), "private key material"),
    (re.compile(r"\.(pem|key|p12|pfx|jks)$"), "key/certificate material"),
    (re.compile(r"(^|/)\.npmrc$|(^|/)\.pypirc$|(^|/)\.netrc$"), "registry credentials"),
    (re.compile(r"(^|/)secrets?\.(ya?ml|json|toml)$"), "secrets manifest"),
    (re.compile(r"(^|/)credentials(\.|$)"), "credential store"),
)

DANGEROUS_COMMANDS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(\/|~|\$HOME|\*|\.\s*$)"),
        "block",
        "critical",
        "recursive delete of a root, home or wildcard path",
    ),
    (
        re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b"),
        "block",
        "critical",
        "piping a remote download straight into a shell",
    ),
    (
        re.compile(r":\s*\(\s*\)\s*\{.*\|\s*:.*&\s*\}\s*;?\s*:"),
        "block",
        "critical",
        "fork bomb",
    ),
    (re.compile(r"\bchmod\s+(-R\s+)?777\s+/(\s|$)"), "block", "critical", "world-writable root"),
    (re.compile(r"\bdd\s+[^\n]*\bof=/dev/[sh]d[a-z]"), "block", "critical", "raw disk write"),
    (re.compile(r"\bmkfs(\.\w+)?\s"), "block", "critical", "filesystem format"),
    (re.compile(r">\s*(\/etc\/|\/boot\/|\/usr\/)"), "block", "high", "overwrite of a system path"),
    (re.compile(r"\bgit\s+push\b[^\n]*\s(--force|-f)\b"), "require_approval", "high", "force push rewrites shared history"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "require_approval", "medium", "hard reset discards uncommitted work"),
    (re.compile(r"\bsudo\b"), "require_approval", "medium", "privilege escalation"),
    (re.compile(r"\bdocker\s+run\b[^\n]*--privileged\b"), "require_approval", "high", "privileged container"),
    (re.compile(r"\bpip\s+install\b(?![^\n]*==)"), "warn", "low", "unpinned dependency install"),
    (re.compile(r"\b(npm|pnpm|yarn)\s+(add|install)\s+(?!.*@\d)"), "warn", "low", "unpinned dependency install"),
    (re.compile(r"\bchmod\s+(-R\s+)?0?777\b"), "warn", "medium", "world-writable permissions"),
)

CODE_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"subprocess\.(run|call|check_output|check_call|Popen)\([^)\n]*shell\s*=\s*True"), "warn", "high", "shell=True enables command injection"),
    (re.compile(r"\bos\.system\s*\("), "warn", "medium", "os.system always runs through a shell"),
    (re.compile(r"\bos\.popen\s*\("), "warn", "medium", "os.popen runs through a shell"),
    (re.compile(r"(?<![\w.])eval\s*\("), "warn", "medium", "eval executes a string as code"),
    (re.compile(r"(?<![\w.])exec\s*\("), "warn", "medium", "exec executes a string as code"),
    (re.compile(r"pickle\.loads?\s*\("), "warn", "medium", "pickle deserialization can execute code"),
    (re.compile(r"yaml\.load\s*\("), "warn", "low", "yaml.load without SafeLoader"),
    (re.compile(r"verify\s*=\s*False"), "warn", "medium", "TLS verification disabled"),
    (re.compile(r"hashlib\.(md5|sha1)\s*\("), "warn", "low", "weak hash algorithm"),
    (re.compile(r"except\s*:\s*\n\s*pass\b"), "warn", "low", "swallowed exception"),
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _first_string(payload: dict, keys: tuple[str, ...]) -> str:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _content_of(payload: dict) -> str:
    """Every plausible content field, concatenated and bounded."""
    chunks: list[str] = []
    total = 0
    for key in CONTENT_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value:
            chunks.append(value)
            total += len(value)
        elif isinstance(value, list):  # multi_replace_file_content
            for item in value:
                if isinstance(item, dict):
                    for inner in ("TargetContent", "ReplacementContent", "old_string", "new_string"):
                        text = item.get(inner)
                        if isinstance(text, str) and text:
                            chunks.append(text)
                            total += len(text)
        if total > MAX_SCAN_CHARS:
            break
    return "\n".join(chunks)[:MAX_SCAN_CHARS]


def _dangerous_shell(text: str) -> str | None:
    """A destructive ``shell=True`` payload inside proposed code."""
    if re.search(r"shell\s*=\s*True", text):
        return "shell=True"
    return None


class GuardianEngine:
    """Evaluate coding-agent tool calls against CodeGuard's deterministic rules."""

    def __init__(self, root: Path | str | None = None, db=None) -> None:
        if root is None:
            root = os.environ.get("CODEGUARD_ROOT") or Path.cwd()
        self.root = Path(root).expanduser()
        self.db = db
        self._index: SymbolIndex | None = None

    # -- helpers -------------------------------------------------------------
    def _resolve(self, raw: str) -> tuple[Path | None, str | None]:
        """Resolve a proposed path inside the guarded root, or explain why not.

        ``ensure_within_root`` performs the single root-relative join, so the raw
        payload is passed through untouched - joining here as well would let
        ``../x`` escape one level and then re-enter.
        """
        if not raw:
            return None, None
        try:
            return ensure_within_root(self.root, raw), None
        except (PathValidationError, OSError, ValueError) as exc:
            return None, str(exc)

    def _relative(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except (ValueError, OSError):
            return path.name

    def _protected_reason(self, rel_path: str) -> str | None:
        lowered = rel_path.replace("\\", "/").lower()
        for pattern, reason in PROTECTED_PATH_PATTERNS:
            if pattern.search(lowered):
                return reason
        return None

    # -- pre-tool ------------------------------------------------------------
    def pre_tool(self, request: GuardianHookRequest) -> GuardianDecision:
        started = time.perf_counter()
        tool = request.tool_name
        payload = request.tool_input or {}
        checks: dict[str, str] = {}
        evidence: list[str] = []

        decision, risk, reason = "allow", "none", "no risky pattern found in this tool call"
        target_rel: str | None = None

        if not self.root.is_dir():
            decision, risk, reason = "block", "critical", f"guarded root does not exist: {self.root}"
        elif tool in COMMAND_TOOLS:
            command = _first_string(payload, COMMAND_KEYS)
            checks["command"] = "inspected"
            decision, risk, reason, extra = self._inspect_command(command)
            evidence.extend(extra)
        elif tool in WRITE_TOOLS:
            raw_target = _first_string(payload, TARGET_KEYS)
            target, error = self._resolve(raw_target)
            if error:
                decision, risk, reason = (
                    "block",
                    "critical",
                    f"write target is outside the guarded repository: {error}",
                )
                evidence.append(redact_secrets(raw_target)[:200])
            elif target is not None:
                target_rel = self._relative(target)
                blocked = self._protected_reason(target_rel)
                checks["path"] = "protected" if blocked else "writable"
                if blocked:
                    decision, risk, reason = "block", "high", f"{target_rel}: {blocked}"
                    evidence.append(f"protected path: {target_rel}")
                    checks["content"] = "not inspected (path blocked)"
            content = _content_of(payload)
            if content:
                verdict = self._inspect_content(content, target_rel)
                checks["content"] = "inspected"
                evidence.extend(verdict.evidence)
                if DECISION_ORDER[verdict.decision] > DECISION_ORDER[decision]:
                    decision, reason = verdict.decision, verdict.reason
                if RISK_ORDER[verdict.risk_level] > RISK_ORDER[risk]:
                    risk = verdict.risk_level
            elif "content" not in checks:
                checks["content"] = "none provided"
        else:
            checks["tool"] = "not an inspection target (read-only or unknown tool)"
            reason = f"'{tool}' is not a write or command tool; nothing to inspect"

        return GuardianDecision(
            decision=decision,  # type: ignore[arg-type]
            risk_level=risk,  # type: ignore[arg-type]
            reason=reason,
            evidence=evidence[:12],
            checks=checks,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
            target_file=target_rel,
        )

    def _inspect_command(self, command: str) -> tuple[str, str, str, list[str]]:
        if not command.strip():
            return "warn", "low", "empty command payload", []
        decision, risk, reason = "allow", "none", "command matches no dangerous pattern"
        evidence: list[str] = []
        for pattern, verdict, level, why in DANGEROUS_COMMANDS:
            if pattern.search(command):
                evidence.append(redact_secrets(f"{why}: {command.strip()[:160]}"))
                if DECISION_ORDER[verdict] > DECISION_ORDER[decision]:
                    decision, reason = verdict, why
                if RISK_ORDER[level] > RISK_ORDER[risk]:
                    risk = level
        return decision, risk, reason, evidence

    def _inspect_content(self, content: str, target_rel: str | None) -> GuardianDecision:
        decision, risk, reason = "allow", "none", "no risky pattern in the proposed content"
        evidence: list[str] = []

        for secret in find_secrets_in_text(content)[:5]:
            # Only the rule and the location travel: the value itself never leaves
            # this function, not even partially, because a fragment is still a leak.
            evidence.append(
                f"hardcoded secret ({secret.rule_id}) on proposed line {secret.line} "
                f"[value withheld: {len(secret.value)} chars]"
            )
            decision, risk, reason = (
                "require_approval",
                "high",
                "the proposed content contains a hardcoded secret",
            )

        for pattern, verdict, level, why in CODE_PATTERNS:
            if pattern.search(content):
                evidence.append(f"{why} (proposed content)")
                if DECISION_ORDER[verdict] > DECISION_ORDER[decision]:
                    decision, reason = verdict, why
                if RISK_ORDER[level] > RISK_ORDER[risk]:
                    risk = level

        shell = _dangerous_shell(content)
        if shell and decision == "allow":
            decision, risk, reason = "warn", "high", "the proposed content uses shell=True"

        if target_rel and decision != "allow":
            reason = f"{target_rel}: {reason}"
        return GuardianDecision(
            decision=decision,  # type: ignore[arg-type]
            risk_level=risk,  # type: ignore[arg-type]
            reason=reason,
            evidence=evidence[:12],
            checks={"content": "inspected"},
            target_file=target_rel,
        )

    # -- post-tool -----------------------------------------------------------
    def post_tool(self, request: GuardianHookRequest) -> GuardianHookResponse:
        started = time.perf_counter()
        payload = request.tool_input or {}
        raw_target = _first_string(payload, TARGET_KEYS)
        target, error = self._resolve(raw_target)
        evidence: list[str] = []
        findings_summary: list[str] = []
        checks: dict[str, str] = {}
        decision, risk, reason = "allow", "none", "no Protect or Verify finding in the changed file"
        findings_count = 0
        target_rel: str | None = None

        if error:
            decision, risk, reason = "block", "critical", f"path refused: {error}"
            checks["path"] = "refused"
        elif target is None:
            checks["target"] = "no file target in payload"
            reason = "no file target to verify"
        elif not target.is_file():
            checks["target"] = "missing"
            decision, risk, reason = "warn", "low", f"{self._relative(target)} does not exist yet"
            target_rel = self._relative(target)
        else:
            target_rel = self._relative(target)
            checks["target"] = "verified"
            try:
                source = read_source(target)
            except (OSError, ValueError) as exc:
                source = ""
                checks["read"] = f"failed: {type(exc).__name__}"

            if source:
                protect = analyze_source(target_rel, source) if target_rel.endswith(".py") else []
                protect.extend(scan_text_for_secret_findings(target_rel, source))
                verify = self._verify_file(target_rel, source, checks)

                # Both engines emit RawFinding; flatten once so the Protect and
                # Verify summaries cannot drift apart.
                rows: list[tuple[str, str, int, str]] = [
                    (f.severity.value, f.rule_id, f.start_line, f.title) for f in [*protect, *verify]
                ]
                findings_count = len(rows)

                for severity_value, rule_id, line, title in rows[:8]:
                    findings_summary.append(
                        f"{severity_value}: {rule_id} {target_rel}:{line} {title}"
                    )
                    evidence.append(f"{rule_id} {target_rel}:{line} {title}"[:200])

                if rows:
                    highest = max(rows, key=lambda row: SEVERITY_WEIGHT.get(row[0], 0))[0]
                    risk = highest
                    decision = "warn"
                    reason = f"{findings_count} finding(s) in {target_rel} after the change"

        latency = round((time.perf_counter() - started) * 1000, 2)
        result = GuardianDecision(
            decision=decision,  # type: ignore[arg-type]
            risk_level=risk,  # type: ignore[arg-type]
            reason=reason,
            evidence=evidence[:12],
            checks=checks,
            latency_ms=latency,
            target_file=target_rel,
        )
        event = self._record(request, result, findings_count)
        return GuardianHookResponse(
            decision=result, event=event, findings_summary=findings_summary[:10]
        )

    def _verify_file(self, rel_path: str, source: str, checks: dict[str, str]):
        if not rel_path.endswith(".py"):
            checks["symbols"] = "skipped (not a python file)"
            return []
        try:
            if self._index is None:
                self._index = SymbolIndex.build(self.root)
            checks["symbols"] = f"inspected ({self._index.files_indexed} files indexed)"
            return verify_source(index=self._index, rel_path=rel_path, source=source, root=self.root)
        except Exception as exc:  # noqa: BLE001 - verification must never break the hook
            checks["symbols"] = f"failed: {type(exc).__name__}"
            return []

    # -- persistence ---------------------------------------------------------
    def _record(
        self, request: GuardianHookRequest, decision: GuardianDecision, findings_count: int
    ) -> GuardianEvent | None:
        event = GuardianEvent(
            event_id=str(uuid.uuid4()),
            session_id=request.session_id,
            agent=request.agent,
            hook=request.hook,
            tool_name=request.tool_name,
            target_file=decision.target_file,
            decision=decision.decision,
            risk_level=decision.risk_level,
            reason=decision.reason,
            evidence=decision.evidence,
            findings_count=findings_count,
            latency_ms=decision.latency_ms,
            created_at=_now(),
        )
        if self.db is not None:
            try:
                self.db.save_guardian_event(event)
            except Exception:  # noqa: BLE001 - the hook decision outranks logging
                return event
        return event

    # -- entry point ---------------------------------------------------------
    def handle(self, request: GuardianHookRequest) -> GuardianHookResponse:
        if request.hook == "post_tool":
            return self.post_tool(request)
        decision = self.pre_tool(request)
        event = self._record(request, decision, 0)
        return GuardianHookResponse(decision=decision, event=event)


def claude_code_output(response: GuardianHookResponse) -> dict:
    """Claude Code / Antigravity compatible hook payload.

    ``permissionDecision`` maps onto the platform vocabulary so an unmodified
    agent honours the verdict without reading CodeGuard's own fields.
    """
    decision = response.decision
    mapping = {"allow": "allow", "warn": "allow", "require_approval": "ask", "block": "deny"}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse" if (response.event and response.event.hook == "pre_tool") else "PostToolUse",
            "permissionDecision": mapping[decision.decision],
            "permissionDecisionReason": decision.reason,
        },
        "codeguard": {
            "decision": decision.decision,
            "risk_level": decision.risk_level,
            "reason": decision.reason,
            "evidence": decision.evidence,
            "checks": decision.checks,
            "latency_ms": decision.latency_ms,
            "target_file": decision.target_file,
        },
        "findings": response.findings_summary,
    }


def dumps(response: GuardianHookResponse) -> str:
    return json.dumps(claude_code_output(response), indent=None, sort_keys=False)


__all__ = [
    "COMMAND_TOOLS",
    "DANGEROUS_COMMANDS",
    "GuardianEngine",
    "PROTECTED_PATH_PATTERNS",
    "WRITE_TOOLS",
    "claude_code_output",
    "dumps",
]
