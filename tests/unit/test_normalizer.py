"""Normalizer: correlation, deduplication, path containment and stable ids."""

from __future__ import annotations

from pathlib import Path

from backend.analysis.base import RawFinding
from backend.intelligence.normalizer import normalize
from backend.schemas.contracts import Confidence, ScannerSource, Severity


def make_raw(**overrides) -> RawFinding:
    payload = dict(
        rule_id="CG-SQLI",
        title="SQL injection",
        category="sql-injection",
        source=ScannerSource.CUSTOM_AST,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="custom description",
        file_path="app.py",
        start_line=4,
        end_line=4,
        cwe_id="CWE-89",
    )
    payload.update(overrides)
    return RawFinding(**payload)


def test_same_line_same_category_is_reported_once(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\ny = 2\nz = 3\ncursor.execute(f'q {v}')\n", encoding="utf-8")
    raw = [
        make_raw(),
        make_raw(source=ScannerSource.BANDIT, rule_id="B608", severity=Severity.MEDIUM, description="bandit text"),
    ]
    findings = normalize(raw, tmp_path)
    assert len(findings) == 1
    assert findings[0].source is ScannerSource.CUSTOM_AST
    assert "Corroborated by: bandit B608" in findings[0].description


def test_custom_ast_wins_a_tie_for_better_guidance(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a\nb\nc\nd\n", encoding="utf-8")
    raw = [
        make_raw(source=ScannerSource.BANDIT, rule_id="B608"),
        make_raw(),
    ]
    chosen = normalize(raw, tmp_path)[0]
    assert chosen.evidence.rule_id == "CG-SQLI"


def test_higher_severity_wins_dedupe(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a\nb\nc\nd\n", encoding="utf-8")
    raw = [
        make_raw(source=ScannerSource.BANDIT, rule_id="B506", category="unsafe-deserialization", severity=Severity.MEDIUM),
        make_raw(category="unsafe-deserialization", severity=Severity.CRITICAL, rule_id="CG-YAML"),
    ]
    chosen = normalize(raw, tmp_path)[0]
    assert chosen.severity is Severity.CRITICAL


def test_different_lines_are_not_collapsed(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("\n".join(["x"] * 20), encoding="utf-8")
    raw = [make_raw(start_line=4, end_line=4), make_raw(start_line=9, end_line=9)]
    assert len(normalize(raw, tmp_path)) == 2


def test_findings_outside_the_root_are_dropped(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("cursor.execute(f'q {v}')\n", encoding="utf-8")
    raw = [make_raw(file_path=str(outside)), make_raw(file_path=str(root / ".." / "outside.py"))]
    assert normalize(raw, root) == []


def test_ids_are_deterministic_and_location_scoped(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a\nb\nc\nd\n", encoding="utf-8")
    first = normalize([make_raw()], tmp_path)[0].finding_id
    second = normalize([make_raw()], tmp_path)[0].finding_id
    moved = normalize([make_raw(start_line=5)], tmp_path)[0].finding_id
    assert first == second
    assert first != moved


def test_ids_are_scoped_to_the_scan(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a\nb\nc\nd\n", encoding="utf-8")
    one = normalize([make_raw()], tmp_path, scan_id="scan-a")[0].finding_id
    two = normalize([make_raw()], tmp_path, scan_id="scan-b")[0].finding_id
    assert one != two
    assert one == normalize([make_raw()], tmp_path, scan_id="scan-a")[0].finding_id


def test_bandit_password_rule_never_leaks_the_value(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("a\nb\nc\nd\n", encoding="utf-8")
    leaked = "SuperSecretValue123"
    raw = [
        make_raw(
            source=ScannerSource.BANDIT,
            rule_id="B105",
            category="hardcoded-secret",
            description=f"Possible hardcoded password: '{leaked}'",
        )
    ]
    finding = normalize(raw, tmp_path)[0]
    assert leaked not in finding.description
    assert "redacted" in finding.description.lower()


def test_secret_snippet_is_redacted_in_evidence(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text("TOKEN = 'ghp_16C7e42F292c6912E7710c838347Ae178B4a'\n", encoding="utf-8")
    raw = [
        make_raw(
            category="hardcoded-secret",
            rule_id="CG-SECRET",
            file_path="auth.py",
            start_line=1,
            end_line=1,
            cwe_id="CWE-798",
        )
    ]
    finding = normalize(raw, tmp_path)[0]
    assert "ghp_16C7" not in finding.evidence.code_snippet
    assert "[REDACTED_SECRET]" in finding.evidence.code_snippet


def test_snippet_has_three_lines_of_context(tmp_path: Path) -> None:
    lines = [f"line{i}" for i in range(1, 21)]
    lines[9] = "cursor.execute(f'q {v}')"
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    finding = normalize([make_raw(start_line=10, end_line=10)], tmp_path)[0]
    snippet_lines = finding.evidence.code_snippet.splitlines()
    assert len(snippet_lines) == 7
    assert snippet_lines[0].strip().startswith("7 |")
    assert snippet_lines[-1].strip().startswith("13 |")
