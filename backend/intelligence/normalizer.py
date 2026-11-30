"""Deduplication, correlation and mapping to the unified finding contract."""

from __future__ import annotations

import uuid
from pathlib import Path

from backend.analysis.base import SEVERITY_ORDER, RawFinding
from backend.analysis.secret_patterns import redact_secrets
from backend.intelligence.evidence import build_evidence
from backend.intelligence.explainer import explain
from backend.schemas.contracts import ScannerSource, Severity, UnifiedFinding

FINDING_NAMESPACE = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")

# When two scanners describe the same weakness we keep the most actionable one.
SOURCE_PRIORITY: dict[ScannerSource, int] = {
    ScannerSource.CUSTOM_AST: 4,
    ScannerSource.GITLEAKS: 3,
    ScannerSource.PIP_AUDIT: 2,
    ScannerSource.BANDIT: 1,
}

# Bandit's "import pickle" style findings are not line-local evidence of a bug;
# they are downgraded so the ranked list stays meaningful.
DOWNGRADE_RULES: dict[str, tuple[Severity, str]] = {
    "B403": (Severity.LOW, "informational: importing a risky module is not itself a vulnerability"),
    "B404": (Severity.LOW, "informational: importing subprocess is not itself a vulnerability"),
    "B603": (Severity.LOW, "subprocess is used without a shell - a low-risk variant"),
}


def _canonical_path(root: Path, raw_path: str) -> str | None:
    try:
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = root / candidate
        resolved = candidate.resolve()
        resolved.relative_to(root.resolve())
    except (ValueError, OSError):
        return None
    return resolved.relative_to(root.resolve()).as_posix()


def _rank(finding: RawFinding) -> tuple:
    return (
        SEVERITY_ORDER.get(finding.severity, 0),
        {"high": 3, "medium": 2, "low": 1}.get(finding.confidence.value, 0),
        SOURCE_PRIORITY.get(finding.source, 0),
        -finding.start_line,
    )


def _corroboration(chosen: RawFinding, group: list[RawFinding]) -> str:
    others: list[str] = []
    for finding in group:
        if finding is chosen:
            continue
        label = finding.source.value
        if finding.rule_id and finding.rule_id not in chosen.rule_id:
            label = f"{label} {finding.rule_id}"
        if label not in others:
            others.append(label)
    if not others:
        return ""
    return f" Corroborated by: {', '.join(sorted(others))}."


def deduplicate(
    raw_findings: list[RawFinding], root: Path
) -> dict[tuple[str, int, str, str], list[RawFinding]]:
    """Group findings that describe the same weakness at the same location.

    Dependency advisories are keyed by advisory id too: two CVEs on the same line
    of requirements.txt are two different problems, not a duplicate.
    """
    groups: dict[tuple[str, int, str, str], list[RawFinding]] = {}
    for finding in raw_findings:
        rel = _canonical_path(root, finding.file_path)
        if rel is None:
            continue  # never surface anything outside the scan root
        discriminator = finding.rule_id if finding.source is ScannerSource.PIP_AUDIT else ""
        key = (rel, finding.start_line, finding.category, discriminator)
        groups.setdefault(key, []).append(finding)
    return groups


def normalize(
    raw_findings: list[RawFinding], root: Path, scan_id: str | None = None
) -> list[UnifiedFinding]:
    """Map raw scanner output onto the canonical contract, deduplicated and ranked.

    ``finding_id`` is a UUID5 over the scan id plus the location and category, so
    it is deterministic within one scan (re-running the same scan gives the same
    ids) while staying unique across scans of the same repository.
    """
    findings: list[UnifiedFinding] = []
    for (rel, line, _category, discriminator), group in deduplicate(raw_findings, root).items():
        chosen = max(group, key=_rank)
        severity = chosen.severity
        note = ""
        if chosen.rule_id in DOWNGRADE_RULES:
            severity, note = DOWNGRADE_RULES[chosen.rule_id]
        description = chosen.description.strip() or chosen.title
        if chosen.source is ScannerSource.BANDIT and chosen.rule_id in {"B105", "B106", "B107"}:
            # Bandit echoes the literal value in its message; never persist that.
            description = (
                "A literal credential value is assigned here. The value is intentionally redacted from this "
                f"report (rule {chosen.rule_id})."
            )
        if note:
            description = f"{description} ({note})" if description else note
        description = f"{description}{_corroboration(chosen, group)}"
        description = redact_secrets(description)

        explanation = explain(chosen)
        suffix = f":{discriminator}" if discriminator else ""
        identity = (
            f"codeguard:{scan_id}:{rel}:{line}:{chosen.category}{suffix}"
            if scan_id
            else f"codeguard:{rel}:{line}:{chosen.category}{suffix}"
        )
        finding_id = str(uuid.uuid5(FINDING_NAMESPACE, identity))
        evidence = build_evidence(root, rel, chosen.start_line, chosen.end_line, chosen.rule_id, chosen.cwe_id)
        if chosen.category == "hardcoded-secret":
            # Evidence is quotable in reports and dashboards: never carry the live value there.
            evidence = evidence.model_copy(update={"code_snippet": redact_secrets(evidence.code_snippet)})
        findings.append(
            UnifiedFinding(
                finding_id=finding_id,
                title=chosen.title,
                category=chosen.category,
                source=chosen.source,
                severity=severity,
                confidence=chosen.confidence,
                description=description[:2000],
                why_it_matters=explanation.why_it_matters,
                deterministic_remediation=explanation.remediation,
                evidence=evidence,
                pillar=chosen.pillar,  # type: ignore[arg-type]
            )
        )

    findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            f.evidence.file_path,
            f.evidence.start_line,
            f.category,
        )
    )
    return findings
