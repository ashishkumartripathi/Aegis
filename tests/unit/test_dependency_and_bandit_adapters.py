"""Scanner adapters: JSON mapping, severity policy and advisory-level dedupe."""

from __future__ import annotations

from pathlib import Path

from backend.analysis.bandit_runner import parse_bandit_output
from backend.analysis.pip_audit_runner import parse_pip_audit_output
from backend.analysis.base import RawFinding
from backend.intelligence.normalizer import normalize
from backend.schemas.contracts import Confidence, ScannerSource, Severity

BANDIT_JSON = """
{
  "results": [
    {
      "filename": "%(root)s/app.py",
      "line_number": 29,
      "line_range": [29],
      "issue_severity": "MEDIUM",
      "issue_confidence": "HIGH",
      "test_id": "B608",
      "test_name": "hardcoded_sql_expressions",
      "issue_text": "Possible SQL injection vector through string-based query construction."
    },
    {
      "filename": "%(root)s/auth.py",
      "line_number": 19,
      "line_range": [19],
      "issue_severity": "HIGH",
      "issue_confidence": "HIGH",
      "test_id": "B324",
      "test_name": "hashlib",
      "issue_text": "Use of weak MD5 hash for security."
    },
    {
      "filename": "%(root)s/clean.py",
      "line_number": 3,
      "line_range": [3],
      "issue_severity": "LOW",
      "issue_confidence": "HIGH",
      "test_id": "B101",
      "test_name": "assert_used",
      "issue_text": "Use of assert detected."
    },
    {
      "filename": "/etc/passwd",
      "line_number": 1,
      "line_range": [1],
      "issue_severity": "HIGH",
      "issue_confidence": "HIGH",
      "test_id": "B602",
      "test_name": "subprocess_popen_with_shell_equals_true",
      "issue_text": "subprocess call with shell=True."
    }
  ]
}
"""


def test_bandit_mapping_and_noise_filter(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "auth.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "clean.py").write_text("x\n", encoding="utf-8")
    posix_root = str(tmp_path).replace("\\", "/")
    findings = parse_bandit_output(BANDIT_JSON % {"root": posix_root + "/"}, tmp_path)

    assert {(f.rule_id, f.start_line, f.category) for f in findings} == {
        ("B608", 29, "sql-injection"),
        ("B324", 19, "weak-crypto"),
    }
    weak_hash = next(f for f in findings if f.rule_id == "B324")
    assert weak_hash.severity is Severity.MEDIUM  # policy ceiling, not bandit's HIGH
    assert weak_hash.cwe_id == "CWE-327"
    assert all(f.file_path != "/etc/passwd" for f in findings)  # outside root dropped


def test_bandit_rejects_garbage() -> None:
    import pytest

    from backend.analysis.base import AnalyzerError

    with pytest.raises(AnalyzerError):
        parse_bandit_output("not json", Path("."))


PIP_AUDIT_JSON = """
{
  "dependencies": [
    {"name": "Flask", "version": "1.0", "vulns": [
        {"id": "GHSA-1", "fix_versions": ["1.0.1"], "description": "CVSS 9.8 issue"},
        {"id": "GHSA-2", "fix_versions": ["1.1.0"], "description": "another issue"}
    ]},
    {"name": "idna", "version": "2.6", "vulns": [
        {"id": "GHSA-3", "fix_versions": [], "description": "no fix yet"}
    ]}
  ]
}
"""

REQUIREMENTS = "# pins\nFlask==1.0\nrequests==2.19.0\n"


def test_pip_audit_keeps_each_advisory_and_labels_transitive() -> None:
    findings = parse_pip_audit_output(PIP_AUDIT_JSON, "requirements.txt", REQUIREMENTS)
    assert len(findings) == 3
    assert {f.rule_id for f in findings} == {"pip-audit:GHSA-1", "pip-audit:GHSA-2", "pip-audit:GHSA-3"}
    flask = next(f for f in findings if f.rule_id == "pip-audit:GHSA-1")
    assert flask.start_line == 2 and flask.extra["pinned_in_manifest"] is True
    assert flask.severity is Severity.CRITICAL  # CVSS 9.8 parsed out of the description

    transitive = next(f for f in findings if f.extra["package"] == "idna")
    assert transitive.start_line == 1
    assert transitive.extra["pinned_in_manifest"] is False
    assert "transitive" in transitive.description
    assert transitive.severity is Severity.MEDIUM  # no fix published


def test_two_advisories_on_one_line_are_not_deduplicated(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
    findings = parse_pip_audit_output(PIP_AUDIT_JSON, "requirements.txt", REQUIREMENTS)
    raw = [
        RawFinding(
            rule_id=f.rule_id,
            title=f.title,
            category=f.category,
            source=ScannerSource.PIP_AUDIT,
            severity=f.severity,
            confidence=Confidence.HIGH,
            description=f.description,
            file_path="requirements.txt",
            start_line=f.start_line,
            end_line=f.end_line,
            cwe_id=f.cwe_id,
        )
        for f in findings
        if f.extra["package"] == "Flask"
    ]
    normalized = normalize(raw, tmp_path)
    assert len(normalized) == 2  # same file+line, different advisories
    assert len({f.finding_id for f in normalized}) == 2
