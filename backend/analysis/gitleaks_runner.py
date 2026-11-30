"""Secret detection: native Gitleaks when present, deterministic built-in fallback otherwise.

The fallback is regex + Shannon-entropy based, needs no network, and is the
reason secret detection works out of the box on a clean machine.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from backend.analysis.base import AnalyzerError, AnalyzerStatus, RawFinding, ScanContext
from backend.analysis.secret_patterns import find_secrets_in_text, shannon_entropy
from backend.ingestion.discovery import DiscoveredProject, ensure_within_root
from backend.ingestion.parser import read_source
from backend.schemas.contracts import Confidence, ScannerSource, Severity

GITLEAKS_TIMEOUT_SECONDS = 180
MAX_SCAN_BYTES = 2 * 1024 * 1024

SEVERITY_BY_RULE: dict[str, Severity] = {
    "aws-access-token": Severity.CRITICAL,
    "aws-secret-key": Severity.CRITICAL,
    "private-key": Severity.CRITICAL,
    "github-pat": Severity.CRITICAL,
    "github-fine-grained-pat": Severity.CRITICAL,
    "generic-api-key": Severity.MEDIUM,
    "jwt": Severity.MEDIUM,
    "slack-access-token": Severity.HIGH,
}


def gitleaks_available() -> bool:
    return shutil.which("gitleaks") is not None


def _severity_for(rule_id: str, entropy: float) -> Severity:
    lowered = rule_id.lower()
    for key, severity in SEVERITY_BY_RULE.items():
        if key in lowered:
            return severity
    return Severity.HIGH if entropy and entropy >= 4.5 else Severity.MEDIUM


def parse_gitleaks_output(payload: str, root: Path) -> list[RawFinding]:
    try:
        data = json.loads(payload or "[]")
    except json.JSONDecodeError as exc:
        raise AnalyzerError(f"gitleaks returned unparsable JSON: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("findings", []) or data.get("leaks", [])
    findings: list[RawFinding] = []
    for leak in data or []:
        filename = str(leak.get("File") or leak.get("file") or "")
        if not filename:
            continue
        try:
            resolved = ensure_within_root(root, filename)
        except ValueError:
            continue
        rel = resolved.relative_to(root.resolve()).as_posix()
        rule_id = str(leak.get("RuleID") or leak.get("ruleId") or "secret")
        entropy = float(leak.get("Entropy") or 0.0)
        start = int(leak.get("StartLine") or leak.get("startLine") or 1)
        end = int(leak.get("EndLine") or leak.get("endLine") or start)
        findings.append(
            RawFinding(
                rule_id=f"gitleaks:{rule_id}",
                title=str(leak.get("Description") or "Secret detected").strip()[:160],
                category="hardcoded-secret",
                source=ScannerSource.GITLEAKS,
                severity=_severity_for(rule_id, entropy),
                confidence=Confidence.HIGH,
                description=(
                    f"Gitleaks rule '{rule_id}' matched credential material in this file. The value is redacted "
                    "from every downstream artifact."
                ),
                file_path=rel,
                start_line=max(1, start),
                end_line=max(1, end),
                cwe_id="CWE-798",
                extra={"gitleaks_rule": rule_id, "entropy": entropy},
            )
        )
    return findings


def scan_text_for_secret_findings(rel_path: str, text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for match in find_secrets_in_text(text):
        severity = Severity(match.severity)
        findings.append(
            RawFinding(
                rule_id=f"builtin:{match.rule_id}",
                title=match.title,
                category=match.category,
                source=ScannerSource.GITLEAKS,
                severity=severity,
                confidence=Confidence(match.confidence),
                description=(
                    f"Pattern '{match.rule_id}' matched a credential-like value. The value itself is never "
                    "stored in findings, reports or AI prompts; it is replaced with [REDACTED_SECRET]."
                ),
                file_path=rel_path,
                start_line=match.line,
                end_line=match.line,
                cwe_id=match.cwe_id,
                extra={"pattern": match.rule_id, "entropy": round(match.entropy or shannon_entropy(match.value), 3)},
            )
        )
    return findings


class GitleaksAnalyzer:
    name = "gitleaks"
    source = ScannerSource.GITLEAKS

    def available(self) -> AnalyzerStatus:
        if gitleaks_available():
            return AnalyzerStatus(name=self.name, available=True, detail="native gitleaks binary")
        return AnalyzerStatus(
            name=self.name,
            available=True,
            detail="built-in regex + entropy fallback (gitleaks binary not on PATH)",
        )

    @property
    def using_native(self) -> bool:
        return gitleaks_available()

    def _run_native(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        with tempfile.TemporaryDirectory(prefix="codeguard-gitleaks-") as tmp:
            report = Path(tmp) / "report.json"
            command = [
                "gitleaks",
                "detect",
                "--source",
                str(project.root),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                str(report),
                "--exit-code",
                "0",
                "--redact",
            ]
            completed = subprocess.run(  # noqa: S603 - explicit argv, shell=False
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=min(ctx.timeout_seconds, GITLEAKS_TIMEOUT_SECONDS),
                shell=False,
                check=False,
            )
            if not report.exists():
                raise AnalyzerError(f"gitleaks produced no report (exit {completed.returncode})")
            return parse_gitleaks_output(report.read_text(encoding="utf-8", errors="replace"), project.root)

    def _run_fallback(self, project: DiscoveredProject) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in project.secret_scan_files:
            try:
                safe = ensure_within_root(project.root, path)
                if safe.stat().st_size > MAX_SCAN_BYTES:
                    continue
                text = read_source(safe)
            except (OSError, ValueError):
                continue
            rel = project.relative(safe)
            findings.extend(scan_text_for_secret_findings(rel, text))
        return findings

    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        if self.using_native:
            try:
                return self._run_native(project, ctx)
            except (AnalyzerError, OSError, subprocess.SubprocessError):
                # Never let a missing/broken binary kill the scan: fall back.
                return self._run_fallback(project)
        return self._run_fallback(project)
