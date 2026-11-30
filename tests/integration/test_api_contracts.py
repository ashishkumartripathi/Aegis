"""The API payload validates against the canonical Pydantic contracts."""

from __future__ import annotations

from backend.api.export import render_html, render_json
from backend.pipeline import run_scan
from backend.schemas.contracts import ScanReport, ScanRequest


def test_report_matches_contract(vulnerable_sample) -> None:
    report = run_scan(ScanRequest(target_path=str(vulnerable_sample))).report
    validated = ScanReport.model_validate_json(report.model_dump_json())
    assert validated.scan_id == report.scan_id
    assert validated.status == "completed"
    assert all(finding.severity.value in {"critical", "high", "medium", "low", "info"} for finding in validated.findings)
    assert all(finding.confidence.value in {"high", "medium", "low"} for finding in validated.findings)
    assert all(finding.source.value in {"bandit", "gitleaks", "pip-audit", "custom-ast"} for finding in validated.findings)


def test_export_is_deterministic(vulnerable_sample) -> None:
    report = run_scan(ScanRequest(target_path=str(vulnerable_sample))).report
    first = render_json(report)
    second = render_json(ScanReport.model_validate_json(report.model_dump_json()))
    assert first == second
    assert render_html(report).count("<section class=\"finding\">") == len(report.findings)


def test_metrics_are_bounded(vulnerable_sample) -> None:
    metrics = run_scan(ScanRequest(target_path=str(vulnerable_sample))).report.metrics
    assert metrics.duration_seconds < 120
    assert metrics.peak_rss_mb < 1024
    assert metrics.files_scanned == 3
