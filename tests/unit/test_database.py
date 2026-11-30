"""SQLite persistence round-trips."""

from __future__ import annotations

from datetime import datetime, timezone

from backend.schemas.contracts import (
    Confidence,
    Evidence,
    PatchProposal,
    ScanMetrics,
    ScanReport,
    ScannerSource,
    Severity,
    UnifiedFinding,
)


def sample_report(scan_id: str = "scan-1") -> ScanReport:
    finding = UnifiedFinding(
        finding_id="f-1",
        title="SQL injection",
        category="sql-injection",
        source=ScannerSource.CUSTOM_AST,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="desc",
        why_it_matters="why",
        deterministic_remediation="fix",
        evidence=Evidence(
            file_path="app.py",
            start_line=4,
            end_line=4,
            code_snippet="   4 | cursor.execute(...)",
            rule_id="CG-SQLI",
            cwe_id="CWE-89",
        ),
    )
    return ScanReport(
        scan_id=scan_id,
        target_path="/tmp/project",
        created_at=datetime.now(timezone.utc),
        status="completed",
        metrics=ScanMetrics(
            duration_seconds=1.5,
            peak_rss_mb=42.0,
            files_scanned=3,
            lines_scanned=100,
            ai_requests_made=0,
            scanners_used=["custom-ast", "bandit"],
        ),
        findings=[finding],
    )


def test_report_roundtrip(db) -> None:
    report = sample_report()
    db.save_report(report)
    loaded = db.get_report("scan-1")
    assert loaded is not None
    assert loaded.findings[0].finding_id == "f-1"
    assert loaded.metrics.scanners_used == ["custom-ast", "bandit"]
    assert loaded.findings[0].evidence.cwe_id == "CWE-89"


def test_list_scans_counts_by_severity(db) -> None:
    db.save_report(sample_report("scan-1"))
    db.save_report(sample_report("scan-2"))
    summaries = db.list_scans()
    assert len(summaries) == 2
    assert summaries[0].critical == 1
    assert summaries[0].total_findings == 1


def test_missing_scan_returns_none(db) -> None:
    assert db.get_report("nope") is None


def test_finding_lookup_pairs_with_scan(db) -> None:
    db.save_report(sample_report())
    stored = db.get_finding("f-1")
    assert stored is not None
    assert stored["scan_id"] == "scan-1"
    assert stored["target_path"] == "/tmp/project"


def test_patch_and_validation_logs(db) -> None:
    db.save_report(sample_report())
    patch = PatchProposal(
        patch_id="p-1",
        finding_id="f-1",
        file_path="app.py",
        unified_diff="--- a/app.py\n+++ b/app.py\n",
        generator="libcst-rule",
    )
    db.save_patch(patch, "scan-1")
    db.log_validation("p-1", "syntax", True, "ok")
    db.update_patch("p-1", "validation_failed", "syntax failed", "f-1")

    row = db.get_patch("p-1")
    assert row is not None and row["status"] == "validation_failed"
    logs = db.get_validation_logs("p-1")
    assert logs[0]["stage"] == "syntax" and logs[0]["ok"] is True

    stored = db.get_finding("f-1")
    assert stored["finding"].patch_proposal.status == "validation_failed"


def test_saving_twice_replaces_findings(db) -> None:
    db.save_report(sample_report())
    db.save_report(sample_report())
    summary = db.list_scans()[0]
    assert summary.total_findings == 1


def test_delete_scan(db) -> None:
    db.save_report(sample_report())
    db.delete_scan("scan-1")
    assert db.get_report("scan-1") is None
