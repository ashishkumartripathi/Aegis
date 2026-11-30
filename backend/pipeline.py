"""Scan orchestration: ingestion -> deterministic analyzers -> intelligence -> persistence.

This is the only place that knows the full order of operations. The API and the
CLI both call it, so their results are identical by construction.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from backend.ai.investigator import investigate
from backend.ai.provider import resolve_provider
from backend.analysis import ALL_ANALYZERS
from backend.analysis.base import AnalyzerError, RawFinding, ScanContext
from backend.ingestion.discovery import PathValidationError, discover, validate_target_path
from backend.intelligence.normalizer import normalize
from backend.monitoring.profiler import ScanProfiler
from backend.schemas.contracts import ScanMetrics, ScanReport, ScanRequest
from backend.storage.database import Database
from backend.verifier.analyzer import SymbolVerifierAnalyzer

MAX_AUTO_INVESTIGATIONS = 5

# The Verify engine runs alongside the security analyzers so one scan answers
# both questions: "is this exploitable?" and "does this code even exist?".
ANALYZERS = (*ALL_ANALYZERS, SymbolVerifierAnalyzer)


@dataclass
class ScanOutcome:
    report: ScanReport
    diagnostics: list[dict] = field(default_factory=list)
    skipped_files: int = 0


def _offline_scan_failure(scan_id: str, target: str, profiler: ScanProfiler, reason: str) -> ScanReport:
    return ScanReport(
        scan_id=scan_id,
        target_path=target,
        created_at=datetime.now(timezone.utc),
        status="failed",
        metrics=ScanMetrics(
            duration_seconds=round(profiler.duration_seconds, 3),
            peak_rss_mb=round(profiler.peak_rss_mb, 3),
            files_scanned=profiler.files_scanned,
            lines_scanned=profiler.lines_scanned,
            ai_requests_made=profiler.ai_requests_made,
            scanners_used=[],
        ),
        findings=[],
    )


def run_scan(request: ScanRequest, db: Database | None = None) -> ScanOutcome:
    """Execute a scan. Raises ``PathValidationError`` only for a bad target."""
    root = validate_target_path(request.target_path)  # raises -> HTTP 400 at the edge
    scan_id = str(uuid.uuid4())
    profiler = ScanProfiler().start()
    diagnostics: list[dict] = []
    raw: list[RawFinding] = []
    status = "completed"
    skipped_files = 0

    try:
        project = discover(root)
        skipped_files = len(project.skipped)
        profiler.record_files(len(project.python_files), project.total_loc)
        diagnostics.append(
            {
                "stage": "discovery",
                "detail": f"{len(project.python_files)} python files, {project.total_loc} LOC, "
                f"{len(project.dependency_files)} manifests, {len(project.skipped)} skipped",
            }
        )

        ctx = ScanContext(root=root, offline_only=request.offline_only, enable_ai=request.enable_ai)

        for analyzer_cls in ANALYZERS:
            analyzer = analyzer_cls()
            try:
                availability = analyzer.available()
            except Exception as exc:  # noqa: BLE001 - availability must never kill a scan
                diagnostics.append({"scanner": analyzer.name, "status": "unavailable", "detail": str(exc)})
                continue
            if not availability.available:
                diagnostics.append(
                    {"scanner": analyzer.name, "status": "unavailable", "detail": availability.detail}
                )
                continue
            try:
                found = analyzer.scan(project, ctx)
            except AnalyzerError as exc:
                diagnostics.append({"scanner": analyzer.name, "status": "skipped", "detail": str(exc)})
                continue
            except Exception as exc:  # noqa: BLE001 - isolate one analyzer's failure
                diagnostics.append(
                    {"scanner": analyzer.name, "status": "failed", "detail": f"{type(exc).__name__}: {exc}"}
                )
                continue
            raw.extend(found)
            profiler.record_scanner(analyzer.name)
            diagnostics.append(
                {"scanner": analyzer.name, "status": "ran", "detail": f"{len(found)} candidate findings"}
            )

        findings = normalize(raw, root, scan_id=scan_id)

        if request.enable_ai:
            decision = resolve_provider(
                offline_only=request.offline_only,
                enable_ai=request.enable_ai,
                external_ai_consent=request.external_ai_consent,
            )
            diagnostics.append(
                {"scanner": "ai-investigator", "status": decision.status, "detail": decision.reason}
            )
            if decision.usable:
                for index, finding in enumerate(findings[:MAX_AUTO_INVESTIGATIONS]):
                    outcome = investigate(finding, decision)
                    profiler.record_ai_request()
                    findings[index] = finding.model_copy(update={"ai_investigation": outcome.investigation})

    except Exception as exc:  # noqa: BLE001 - persisted as a failed scan, never a crash
        status = "failed"
        diagnostics.append({"stage": "pipeline", "status": "failed", "detail": f"{type(exc).__name__}: {exc}"})
        findings = []
    finally:
        profiler.stop()

    report = ScanReport(
        scan_id=scan_id,
        target_path=str(root),
        created_at=datetime.now(timezone.utc),
        status=status,  # type: ignore[arg-type]
        metrics=profiler.metrics(),
        findings=findings,
    )

    if db is not None:
        db.save_report(report)

    return ScanOutcome(report=report, diagnostics=diagnostics, skipped_files=skipped_files)


def scanner_health() -> dict[str, dict]:
    """Availability of every deterministic scanner (no network calls)."""
    health: dict[str, dict] = {}
    for analyzer_cls in ANALYZERS:
        analyzer = analyzer_cls()
        try:
            status = analyzer.available()
            health[analyzer.name] = {"available": status.available, "detail": status.detail}
        except Exception as exc:  # noqa: BLE001
            health[analyzer.name] = {"available": False, "detail": str(exc)}
    return health


__all__ = ["ScanOutcome", "PathValidationError", "run_scan", "scanner_health"]
