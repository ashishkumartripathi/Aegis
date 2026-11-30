"""Improve engine: verified feedback, calibration and dataset export."""

from __future__ import annotations

import json

import pytest

from backend.learning import ConfidenceCalibrator, FeedbackStore, fingerprint_for, normalize_signature
from backend.schemas.contracts import (
    Confidence,
    Evidence,
    FeedbackRequest,
    ScannerSource,
    Severity,
    UnifiedFinding,
)


def _save(db, findings) -> None:
    """Persist findings so FeedbackStore can derive fingerprints from real records."""
    from datetime import datetime, timezone

    from backend.schemas.contracts import ScanMetrics, ScanReport

    db.save_report(
        ScanReport(
            scan_id="scan-test",
            target_path=".",
            created_at=datetime.now(timezone.utc),
            status="completed",
            metrics=ScanMetrics(
                duration_seconds=0.1, peak_rss_mb=1.0, files_scanned=1, lines_scanned=1
            ),
            findings=list(findings),
        )
    )


def _finding(**overrides) -> UnifiedFinding:
    payload = {
        "finding_id": "finding-sqli",
        "title": "SQL query built with string interpolation",
        "category": "sql-injection",
        "source": ScannerSource.CUSTOM_AST,
        "severity": Severity.CRITICAL,
        "confidence": Confidence.HIGH,
        "description": "demo",
        "why_it_matters": "demo",
        "deterministic_remediation": "demo",
        "evidence": Evidence(
            file_path="app.py",
            start_line=29,
            end_line=29,
            code_snippet="   29 | cursor.execute(f'...')",
            rule_id="CG-SQLI",
            cwe_id="CWE-89",
        ),
    }
    payload.update(overrides)
    return UnifiedFinding(**payload)


def test_signature_ignores_location_and_case() -> None:
    assert normalize_signature("SQL query built with string interpolation") == normalize_signature(
        "sql query built with string interpolation"
    )


def test_fingerprint_is_stable_across_locations() -> None:
    first = _finding()
    moved = _finding(
        finding_id="finding-sqli-2",
        evidence=first.evidence.model_copy(update={"file_path": "other.py", "start_line": 7}),
    )
    assert fingerprint_for(first) == fingerprint_for(moved)
    assert fingerprint_for(first).startswith("sql-injection:CG-SQLI:")


def test_fingerprint_separates_rules() -> None:
    sqli = _finding()
    yaml = _finding(
        finding_id="finding-yaml",
        title="Unsafe YAML deserialization",
        category="unsafe-deserialization",
        evidence=sqli.evidence.model_copy(update={"rule_id": "CG-YAML"}),
    )
    assert fingerprint_for(sqli) != fingerprint_for(yaml)


def test_feedback_is_persisted_and_counted(db) -> None:
    db.save_report(
        __import__("backend.schemas.contracts", fromlist=["ScanReport"]).ScanReport(
            scan_id="scan-1",
            target_path=".",
            created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            status="completed",
            metrics=__import__("backend.schemas.contracts", fromlist=["ScanMetrics"]).ScanMetrics(
                duration_seconds=0.1, peak_rss_mb=1.0, files_scanned=1, lines_scanned=1
            ),
            findings=[_finding()],
        )
    )
    store = FeedbackStore(db)
    record = store.record(FeedbackRequest(finding_id="finding-sqli", verdict="false_positive", developer_note="parameterised"))

    assert record.pillar == "protect"
    assert record.rule_id == "CG-SQLI"
    assert record.fingerprint == fingerprint_for(_finding())
    assert db.feedback_rows()[0]["verdict"] == "false_positive"

    stats = store.stats()
    assert stats.total == 1
    assert stats.false_positive == 1
    assert stats.protect == 1
    assert stats.distinct_fingerprints == 1


def test_one_row_per_finding_when_the_verdict_changes(db) -> None:
    store = FeedbackStore(db)
    store.record(
        FeedbackRequest(finding_id="f-1", verdict="confirmed_vulnerability", category="sql-injection", rule_id="CG-SQLI")
    )
    store.record(
        FeedbackRequest(finding_id="f-1", verdict="false_positive", category="sql-injection", rule_id="CG-SQLI")
    )
    rows = db.feedback_rows()
    assert len(rows) == 1
    assert rows[0]["verdict"] == "false_positive"
    assert store.stats().total == 1


def test_unknown_finding_requires_identity(db) -> None:
    store = FeedbackStore(db)
    with pytest.raises(ValueError):
        store.record(FeedbackRequest(finding_id="missing", verdict="accepted_risk"))


def test_calibrator_downgrades_confirmed_false_positives(db) -> None:
    finding = _finding()
    _save(db, [finding])
    store = FeedbackStore(db)
    store.record(FeedbackRequest(finding_id=finding.finding_id, verdict="false_positive"))
    calibrator = ConfidenceCalibrator(db)
    result = calibrator.calibration_for(finding)

    assert result.original_confidence is Confidence.HIGH
    assert result.calibrated_confidence is Confidence.MEDIUM
    assert result.sample_size == 1
    assert "false_positive" in result.reason
    assert calibrator.calibrate(finding).confidence is Confidence.MEDIUM
    # Severity is never touched by calibration.
    assert calibrator.calibrate(finding).severity is Severity.CRITICAL


def test_calibrator_boosts_confirmed_issues(db) -> None:
    store = FeedbackStore(db)
    finding = _finding(
        finding_id="f-2",
        title="'account' is not defined in 'models'",
        category="unverified_api_reference",
        confidence=Confidence.LOW,
        evidence=Evidence(
            file_path="service.py",
            start_line=18,
            end_line=18,
            code_snippet="x",
            rule_id="CG-SYMBOL",
        ),
    )
    _save(db, [finding])
    store.record(FeedbackRequest(finding_id=finding.finding_id, verdict="confirmed_hallucination"))
    calibrator = ConfidenceCalibrator(db)
    result = calibrator.calibration_for(finding)
    assert result.sample_size == 1
    assert result.calibrated_confidence is Confidence.MEDIUM


def test_calibrator_leaves_unlabelled_fingerprints_alone(db) -> None:
    result = ConfidenceCalibrator(db).calibration_for(_finding())
    assert result.sample_size == 0
    assert result.calibrated_confidence == result.original_confidence
    assert "no verified feedback" in result.reason


def test_calibrator_refuses_a_split_history(db) -> None:
    first = _finding()
    second = _finding(
        finding_id="finding-sqli-b",
        evidence=first.evidence.model_copy(update={"start_line": 31}),
    )
    # Same rule, same signature, different line: calibration generalizes across location.
    assert fingerprint_for(first) == fingerprint_for(second)
    _save(db, [first, second])

    store = FeedbackStore(db)
    store.record(FeedbackRequest(finding_id=first.finding_id, verdict="false_positive"))
    store.record(FeedbackRequest(finding_id=second.finding_id, verdict="confirmed_vulnerability"))

    result = ConfidenceCalibrator(db, min_share=0.9).calibration_for(first)
    assert result.sample_size == 2
    assert result.calibrated_confidence == result.original_confidence
    assert "split" in result.reason


def test_jsonl_export_is_labelled_and_machine_readable(db) -> None:
    store = FeedbackStore(db)
    store.record(
        FeedbackRequest(
            finding_id="f-3",
            verdict="confirmed_vulnerability",
            category="sql-injection",
            rule_id="CG-SQLI",
            developer_note="reachable from /login",
        )
    )
    payload = store.export_training_jsonl()
    assert payload.endswith("\n")
    rows = [json.loads(line) for line in payload.splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["label"] == 1
    assert row["verdict"] == "confirmed_vulnerability"
    assert row["features"]["rule_id"] == "CG-SQLI"
    assert "file_path" not in json.dumps(row)  # no location leaks into the dataset
    assert "app.py" not in payload


def test_export_is_exposed_through_the_calibrator(db) -> None:
    store = FeedbackStore(db)
    store.record(
        FeedbackRequest(finding_id="f-4", verdict="accepted_risk", category="weak-crypto", rule_id="CG-WEAKHASH")
    )
    rows = [json.loads(line) for line in ConfidenceCalibrator(db).export_training_jsonl().splitlines()]
    assert rows[0]["label"] is None  # accepted risk is not a truth label
