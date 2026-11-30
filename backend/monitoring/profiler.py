"""Resource profiling for a scan: wall clock, peak RSS, CPU time, AI requests."""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

import psutil

from backend.schemas.contracts import ScanMetrics

MB = 1024 * 1024


@dataclass
class ProfilerSnapshot:
    duration_seconds: float
    peak_rss_mb: float
    cpu_seconds: float
    files_scanned: int
    lines_scanned: int
    ai_requests_made: int
    scanners_used: list[str] = field(default_factory=list)

    def to_metrics(self) -> ScanMetrics:
        return ScanMetrics(
            duration_seconds=round(self.duration_seconds, 3),
            peak_rss_mb=round(self.peak_rss_mb, 3),
            files_scanned=self.files_scanned,
            lines_scanned=self.lines_scanned,
            ai_requests_made=self.ai_requests_made,
            scanners_used=list(self.scanners_used),
        )


class ScanProfiler:
    """Context manager that samples process RSS in a background thread.

    ``resource.getrusage`` is not available on Windows, so ``psutil`` is the
    portable source of truth. The sampler is cheap (one syscall every 0.2s).
    """

    def __init__(self, sample_interval: float = 0.2) -> None:
        self.sample_interval = max(0.02, float(sample_interval))
        self._process = psutil.Process(os.getpid())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_wall: float | None = None
        self._cpu_start: float = 0.0
        self._duration: float | None = None
        self._peak_rss_mb = self._rss()
        self.ai_requests_made = 0
        self.files_scanned = 0
        self.lines_scanned = 0
        self.scanners_used: list[str] = []

    # -- internals ---------------------------------------------------------
    def _rss(self) -> float:
        try:
            return self._process.memory_info().rss / MB
        except (psutil.Error, OSError):  # pragma: no cover - process gone
            return 0.0

    def _sample_loop(self) -> None:
        while not self._stop.wait(self.sample_interval):
            rss = self._rss()
            if rss > self._peak_rss_mb:
                self._peak_rss_mb = rss

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "ScanProfiler":
        if self._start_wall is not None:
            return self
        self._peak_rss_mb = self._rss()
        self._start_wall = time.perf_counter()
        self._cpu_start = time.process_time()
        self._stop.clear()
        self._thread = threading.Thread(target=self._sample_loop, name="codeguard-profiler", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> "ScanProfiler":
        if self._start_wall is None:
            return self
        self._duration = time.perf_counter() - self._start_wall
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._peak_rss_mb = max(self._peak_rss_mb, self._rss())
        self._start_wall = None
        return self

    def __enter__(self) -> "ScanProfiler":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    # -- instrumentation ---------------------------------------------------
    def record_files(self, files: int, lines: int) -> None:
        self.files_scanned = max(self.files_scanned, int(files))
        self.lines_scanned = max(self.lines_scanned, int(lines))

    def record_scanner(self, name: str) -> None:
        if name not in self.scanners_used:
            self.scanners_used.append(name)

    def record_ai_request(self) -> None:
        self.ai_requests_made += 1

    # -- readers -----------------------------------------------------------
    @property
    def duration_seconds(self) -> float:
        if self._duration is not None:
            return self._duration
        if self._start_wall is None:
            return 0.0
        return time.perf_counter() - self._start_wall

    @property
    def cpu_seconds(self) -> float:
        return max(0.0, time.process_time() - self._cpu_start)

    @property
    def peak_rss_mb(self) -> float:
        return max(self._peak_rss_mb, self._rss())

    def snapshot(self) -> ProfilerSnapshot:
        return ProfilerSnapshot(
            duration_seconds=self.duration_seconds,
            peak_rss_mb=self.peak_rss_mb,
            cpu_seconds=self.cpu_seconds,
            files_scanned=self.files_scanned,
            lines_scanned=self.lines_scanned,
            ai_requests_made=self.ai_requests_made,
            scanners_used=list(self.scanners_used),
        )

    def metrics(self) -> ScanMetrics:
        return self.snapshot().to_metrics()
