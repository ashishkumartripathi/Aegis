"""Profiler metrics are real measurements, not placeholders."""

from __future__ import annotations

import time

from backend.monitoring.profiler import ScanProfiler


def test_metrics_are_populated() -> None:
    with ScanProfiler(sample_interval=0.01) as profiler:
        time.sleep(0.12)
        profiler.record_files(12, 480)
        profiler.record_scanner("bandit")
        profiler.record_scanner("bandit")
        profiler.record_scanner("custom-ast")
        profiler.record_ai_request()

    metrics = profiler.metrics()
    assert metrics.duration_seconds >= 0.1
    assert metrics.peak_rss_mb > 0
    assert metrics.files_scanned == 12
    assert metrics.lines_scanned == 480
    assert metrics.ai_requests_made == 1
    assert metrics.scanners_used == ["bandit", "custom-ast"]


def test_duration_survives_without_context_manager() -> None:
    profiler = ScanProfiler().start()
    time.sleep(0.05)
    duration = profiler.duration_seconds
    profiler.stop()
    assert duration >= 0.04
    assert profiler.cpu_seconds >= 0


def test_stop_is_idempotent() -> None:
    profiler = ScanProfiler(sample_interval=0.01).start()
    profiler.stop()
    first = profiler.metrics().duration_seconds
    profiler.stop()
    assert profiler.metrics().duration_seconds == first
