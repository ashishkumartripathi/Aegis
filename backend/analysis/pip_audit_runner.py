"""Dependency vulnerability scanning via pip-audit.

pip-audit needs an advisory database, which normally means network access. In
offline mode the analyzer refuses to run at all (zero network guarantee) and the
pipeline records the skip reason instead of silently reporting "no issues".
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

from backend.analysis.base import AnalyzerError, AnalyzerStatus, RawFinding, ScanContext
from backend.ingestion.discovery import DiscoveredProject, ensure_within_root
from backend.schemas.contracts import Confidence, ScannerSource, Severity

PIP_AUDIT_TIMEOUT_SECONDS = 240
CVSS_RE = re.compile(r"CVSS[^0-9]{0,20}([0-9]{1,2}(?:\.[0-9])?)", re.IGNORECASE)


def pip_audit_available() -> bool:
    return importlib.util.find_spec("pip_audit") is not None


def _severity_from_cvss(score: float | None, has_fix: bool) -> Severity:
    if score is not None:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW
    return Severity.HIGH if has_fix else Severity.MEDIUM


def _finding_line(requirements_text: str, name: str) -> tuple[int, bool]:
    """Locate a package in the manifest: ``(line, pinned_in_this_file)``."""
    normalized = re.sub(r"[-_.]+", "-", name).lower()
    for index, line in enumerate(requirements_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        candidate = re.split(r"[<>=!~\[;\s]", stripped, maxsplit=1)[0]
        if re.sub(r"[-_.]+", "-", candidate).lower() == normalized:
            return index, True
    return 1, False


def parse_pip_audit_output(payload: str, rel_path: str, requirements_text: str = "") -> list[RawFinding]:
    try:
        data = json.loads(payload or "{}")
    except json.JSONDecodeError as exc:
        raise AnalyzerError(f"pip-audit returned unparsable JSON: {exc}") from exc

    dependencies = data.get("dependencies") if isinstance(data, dict) else data
    if dependencies is None:
        dependencies = []

    findings: list[RawFinding] = []
    for dependency in dependencies or []:
        name = str(dependency.get("name") or "unknown")
        version = str(dependency.get("version") or "unknown")
        for vuln in dependency.get("vulns", []) or []:
            vuln_id = str(vuln.get("id") or "UNKNOWN")
            fixes = [str(v) for v in (vuln.get("fix_versions") or [])]
            description = str(vuln.get("description") or "").strip()
            match = CVSS_RE.search(description)
            score = float(match.group(1)) if match else None
            severity = _severity_from_cvss(score, bool(fixes))
            fix_hint = f"Upgrade to {', '.join(fixes)}." if fixes else "No fixed release is published yet."
            line, pinned = _finding_line(requirements_text, name)
            transitive_note = (
                ""
                if pinned
                else " This is a transitive dependency resolved from the manifest, not a direct pin."
            )
            findings.append(
                RawFinding(
                    rule_id=f"pip-audit:{vuln_id}",
                    title=f"Vulnerable dependency: {name} {version} ({vuln_id})",
                    category="vulnerable-dependency",
                    source=ScannerSource.PIP_AUDIT,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    description=(
                        f"{name} {version} is affected by {vuln_id}. {description[:300]}".strip()
                        + transitive_note
                    ),
                    file_path=rel_path,
                    start_line=line,
                    end_line=line,
                    cwe_id="CWE-1395",
                    extra={
                        "package": name,
                        "version": version,
                        "advisory": vuln_id,
                        "fix_versions": fixes,
                        "cvss": score,
                        "pinned_in_manifest": pinned,
                        "remediation_hint": fix_hint,
                    },
                )
            )
    return findings


class PipAuditAnalyzer:
    name = "pip-audit"
    source = ScannerSource.PIP_AUDIT

    def available(self) -> AnalyzerStatus:
        ok = pip_audit_available()
        return AnalyzerStatus(
            name=self.name, available=ok, detail="installed" if ok else "not installed (pip install pip-audit)"
        )

    def _candidate_manifests(self, project: DiscoveredProject) -> list[Path]:
        manifests: list[Path] = []
        for path in project.dependency_files:
            if path.name.startswith("requirements") and path.suffix == ".txt":
                manifests.append(path)
        if not manifests:
            for path in project.dependency_files:
                if path.name in {"pyproject.toml", "Pipfile"}:
                    manifests.append(path)
        return manifests

    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        if ctx.offline_only:
            raise AnalyzerError("skipped: offline_only=True forbids advisory database lookups")
        if not self.available().available:
            raise AnalyzerError("pip-audit is not installed")

        manifests = self._candidate_manifests(project)
        if not manifests:
            raise AnalyzerError("no dependency manifest found (requirements*.txt / pyproject.toml)")

        findings: list[RawFinding] = []
        for manifest in manifests[:5]:
            try:
                safe = ensure_within_root(project.root, manifest)
            except ValueError:
                continue
            rel = project.relative(safe)
            command = [
                sys.executable,
                "-m",
                "pip_audit",
                "-r",
                str(safe),
                "-f",
                "json",
                "--progress-spinner",
                "off",
            ]
            try:
                completed = subprocess.run(  # noqa: S603 - explicit argv, shell=False
                    command,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=min(ctx.timeout_seconds, PIP_AUDIT_TIMEOUT_SECONDS),
                    shell=False,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise AnalyzerError("pip-audit timed out") from exc
            except OSError as exc:
                raise AnalyzerError(f"pip-audit could not start: {exc}") from exc

            if completed.returncode not in (0, 1):
                stderr = (completed.stderr or "").strip().splitlines()
                reason = stderr[-1][:200] if stderr else f"exit code {completed.returncode}"
                raise AnalyzerError(f"pip-audit unavailable: {reason}")
            try:
                requirements_text = safe.read_text(encoding="utf-8", errors="replace")
            except OSError:
                requirements_text = ""
            findings.extend(parse_pip_audit_output(completed.stdout, rel, requirements_text))
        return findings
