"""Analyzer interface shared by every deterministic scanner."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from backend.ingestion.discovery import DiscoveredProject
from backend.schemas.contracts import Confidence, ScannerSource, Severity


class AnalyzerError(RuntimeError):
    """Raised when an external analyzer cannot complete; the pipeline records it."""


@dataclass(frozen=True)
class ScanContext:
    root: Path
    offline_only: bool = True
    enable_ai: bool = False
    timeout_seconds: float = 600.0


@dataclass
class RawFinding:
    """Scanner-native result before normalisation.

    ``file_path`` is always an absolute path that has already been proven to sit
    inside the scan root. ``category`` is a stable slug used for correlation
    across scanners; ``rule_id`` keeps the native rule identity for explainers
    and patch selection. ``pillar`` separates security weaknesses from
    repository-grounded correctness problems (the Verify engine).
    """

    rule_id: str
    title: str
    category: str
    source: ScannerSource
    severity: Severity
    confidence: Confidence
    description: str
    file_path: str
    start_line: int
    end_line: int
    cwe_id: str | None = None
    extra: dict = field(default_factory=dict)
    pillar: str = "protect"

    def sort_key(self) -> tuple:
        return (self.file_path, self.start_line, self.category, self.rule_id)


@dataclass
class AnalyzerStatus:
    name: str
    available: bool
    detail: str = ""


class Analyzer(ABC):
    name: str = "analyzer"
    source: ScannerSource

    @abstractmethod
    def available(self) -> AnalyzerStatus:  # pragma: no cover - interface
        ...

    @abstractmethod
    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:  # pragma: no cover
        ...


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}
