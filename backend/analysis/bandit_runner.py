"""Bandit integration.

Bandit is invoked with an explicit argv list (``shell=False``) and JSON output.
Its results are mapped onto the shared category vocabulary so that overlapping
findings from the custom AST rules can be correlated instead of duplicated.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from backend.analysis.base import AnalyzerError, AnalyzerStatus, RawFinding, ScanContext
from backend.ingestion.discovery import EXCLUDED_DIR_NAMES, DiscoveredProject, ensure_within_root
from backend.schemas.contracts import Confidence, ScannerSource, Severity

BANDIT_TIMEOUT_SECONDS = 300

# Test IDs that are pure style/noise for a security review.
NOISE_RULE_IDS = {"B101"}  # assert_used

TITLES: dict[str, str] = {
    "B102": "exec() used",
    "B105": "Hardcoded password string",
    "B106": "Hardcoded password passed as argument",
    "B107": "Hardcoded password default value",
    "B108": "Insecure temporary file",
    "B110": "Try/except/pass swallows errors",
    "B112": "Try/except/continue swallows errors",
    "B201": "Flask debug mode enabled",
    "B301": "Pickle deserialization",
    "B303": "Weak hash algorithm (md5/sha1)",
    "B307": "eval() used",
    "B324": "hashlib call with insecure algorithm",
    "B403": "Import of pickle module",
    "B404": "Import of subprocess module",
    "B506": "yaml.load() used",
    "B602": "subprocess call with shell=True",
    "B603": "subprocess call without shell",
    "B605": "os.system / shell invocation",
    "B608": "Possible SQL injection",
    "B610": "Django extra() injection",
    "B611": "Django RawSQL injection",
    "B613": "Trojan source: bidirectional control characters",
}

CWE_BY_TEST: dict[str, str] = {
    "B102": "CWE-95",
    "B105": "CWE-798",
    "B106": "CWE-798",
    "B107": "CWE-798",
    "B108": "CWE-377",
    "B110": "CWE-703",
    "B112": "CWE-703",
    "B201": "CWE-489",
    "B301": "CWE-502",
    "B303": "CWE-327",
    "B307": "CWE-95",
    "B324": "CWE-327",
    "B403": "CWE-502",
    "B404": "CWE-78",
    "B506": "CWE-502",
    "B602": "CWE-78",
    "B603": "CWE-78",
    "B605": "CWE-78",
    "B608": "CWE-89",
    "B610": "CWE-89",
    "B611": "CWE-89",
    "B613": "CWE-838",
    "B311": "CWE-330",
}

CATEGORY_BY_TEST: dict[str, str] = {
    "B102": "code-execution",
    "B105": "hardcoded-secret",
    "B106": "hardcoded-secret",
    "B107": "hardcoded-secret",
    "B108": "insecure-temp-file",
    "B110": "error-handling",
    "B112": "error-handling",
    "B201": "debug-config",
    "B301": "unsafe-deserialization",
    "B303": "weak-crypto",
    "B307": "code-execution",
    "B324": "weak-crypto",
    "B403": "unsafe-deserialization",
    "B404": "command-injection",
    "B506": "unsafe-deserialization",
    "B602": "command-injection",
    "B603": "command-injection",
    "B605": "command-injection",
    "B608": "sql-injection",
    "B610": "sql-injection",
    "B611": "sql-injection",
    "B613": "obfuscation",
    "B311": "insecure-random",
}

# Policy: weak hashes are medium severity regardless of scanner, so a report does
# not change severity just because one scanner happens to be installed.
SEVERITY_CEILING: dict[str, Severity] = {
    "B303": Severity.MEDIUM,
    "B324": Severity.MEDIUM,
}

SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNDEFINED": Severity.LOW,
}


def bandit_available() -> bool:
    return importlib.util.find_spec("bandit") is not None


def _confidence(value: str) -> Confidence:
    lowered = (value or "").lower()
    if lowered.startswith("high"):
        return Confidence.HIGH
    if lowered.startswith("medium"):
        return Confidence.MEDIUM
    return Confidence.LOW


def _build_command(root: Path, excluded: str) -> list[str]:
    return [
        sys.executable,
        "-m",
        "bandit",
        "-r",
        str(root),
        "-f",
        "json",
        "-q",
        "-x",
        excluded,
    ]


def parse_bandit_output(payload: str, root: Path) -> list[RawFinding]:
    """Map a Bandit JSON document to raw findings (pure function, unit-testable)."""
    try:
        data = json.loads(payload or "{}")
    except json.JSONDecodeError as exc:
        raise AnalyzerError(f"bandit returned unparsable JSON: {exc}") from exc

    findings: list[RawFinding] = []
    for result in data.get("results", []) or []:
        test_id = str(result.get("test_id") or "")
        if test_id in NOISE_RULE_IDS:
            continue
        filename = str(result.get("filename") or "")
        if not filename:
            continue
        try:
            resolved = ensure_within_root(root, filename)
        except ValueError:
            continue  # a scanner must never leak findings from outside the target
        rel = resolved.relative_to(root.resolve()).as_posix()
        line = int(result.get("line_number") or 1)
        line_range = result.get("line_range") or [line]
        end_line = int(max(line_range) if isinstance(line_range, list) else line)
        severity = SEVERITY_MAP.get(str(result.get("issue_severity") or "").upper(), Severity.MEDIUM)
        if test_id in SEVERITY_CEILING:
            severity = SEVERITY_CEILING[test_id]
        description = str(result.get("issue_text") or "").strip()
        findings.append(
            RawFinding(
                rule_id=test_id or "B000",
                title=TITLES.get(test_id, str(result.get("test_name") or "Bandit finding").replace("_", " ").title()),
                category=CATEGORY_BY_TEST.get(test_id, "general-security"),
                source=ScannerSource.BANDIT,
                severity=severity,
                confidence=_confidence(str(result.get("issue_confidence") or "")),
                description=description,
                file_path=rel,
                start_line=max(1, line),
                end_line=max(1, end_line),
                cwe_id=CWE_BY_TEST.get(test_id, "CWE-693"),
                extra={
                    "bandit_test_name": result.get("test_name"),
                    "bandit_line_range": line_range,
                    "bandit_more_info": result.get("more_info"),
                },
            )
        )
    return findings


class BanditAnalyzer:
    name = "bandit"
    source = ScannerSource.BANDIT

    def available(self) -> AnalyzerStatus:
        ok = bandit_available()
        return AnalyzerStatus(
            name=self.name, available=ok, detail="installed" if ok else "not installed (pip install bandit)"
        )

    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        if not self.available().available:
            raise AnalyzerError("bandit is not installed")
        excluded = ",".join(sorted(EXCLUDED_DIR_NAMES))
        command = _build_command(project.root, excluded)
        try:
            completed = subprocess.run(  # noqa: S603 - explicit argv, shell=False
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=min(ctx.timeout_seconds, BANDIT_TIMEOUT_SECONDS),
                shell=False,
                check=False,
                cwd=str(project.root),
            )
        except subprocess.TimeoutExpired as exc:
            raise AnalyzerError("bandit timed out") from exc
        except OSError as exc:
            raise AnalyzerError(f"bandit could not start: {exc}") from exc

        if completed.returncode not in (0, 1):  # 1 == findings present
            raise AnalyzerError(f"bandit failed with exit code {completed.returncode}: {completed.stderr[:400]}")
        return parse_bandit_output(completed.stdout, project.root)
