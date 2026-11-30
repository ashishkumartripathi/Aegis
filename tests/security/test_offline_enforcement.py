"""offline_only=True must produce zero network activity."""

from __future__ import annotations

import socket

import pytest

from backend.ai.investigator import investigate
from backend.ai.provider import ProviderDecision, resolve_provider
from backend.analysis.base import AnalyzerError, ScanContext
from backend.analysis.pip_audit_runner import PipAuditAnalyzer
from backend.ingestion.discovery import discover
from backend.pipeline import run_scan
from backend.schemas.contracts import ScanRequest


@pytest.fixture
def no_network(monkeypatch):
    """Any attempt to open a connection fails loudly."""

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("network access attempted during an offline scan")

    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    return monkeypatch


def test_offline_scan_completes_without_network(no_network, vulnerable_sample, tmp_path) -> None:
    outcome = run_scan(
        ScanRequest(target_path=str(vulnerable_sample), offline_only=True, enable_ai=False),
        db=None,
    )
    report = outcome.report
    assert report.status == "completed"
    assert report.metrics.ai_requests_made == 0
    assert len(report.findings) > 0
    assert "custom-ast" in report.metrics.scanners_used
    assert "ai-investigator" not in report.metrics.scanners_used


def test_enable_ai_is_blocked_while_offline(no_network, vulnerable_sample) -> None:
    outcome = run_scan(
        ScanRequest(target_path=str(vulnerable_sample), offline_only=True, enable_ai=True),
        db=None,
    )
    assert outcome.report.status == "completed"
    assert outcome.report.metrics.ai_requests_made == 0
    assert all(f.ai_investigation.status in {"not_requested", "blocked_offline"} for f in outcome.report.findings)
    assert any(d.get("status") == "blocked_offline" for d in outcome.diagnostics)


def test_provider_resolution_short_circuits_offline() -> None:
    decision = resolve_provider(offline_only=True, enable_ai=True, external_ai_consent=True)
    assert decision.status == "blocked_offline"
    assert decision.provider is None


def test_investigation_cannot_touch_the_network_offline(no_network, vulnerable_sample) -> None:
    from backend.pipeline import run_scan as scan

    report = scan(ScanRequest(target_path=str(vulnerable_sample))).report
    decision = ProviderDecision(status="blocked_offline", reason="offline", provider=None)
    outcome = investigate(report.findings[0], decision)
    assert outcome.investigation.status == "blocked_offline"
    assert outcome.investigation.provider is None


def test_pip_audit_refuses_to_run_offline(vulnerable_sample) -> None:
    project = discover(vulnerable_sample)
    ctx = ScanContext(root=vulnerable_sample, offline_only=True)
    with pytest.raises(AnalyzerError, match="offline_only"):
        PipAuditAnalyzer().scan(project, ctx)
