"""Analyzer adapter so the Verify engine participates in normal scans.

Registering it here (rather than inside ``backend.analysis``) keeps the
dependency direction one-way: security analyzers never import the verifier.
The index is built once per scan and reused for every file.
"""

from __future__ import annotations

from backend.analysis.base import AnalyzerStatus, RawFinding, ScanContext
from backend.ingestion.discovery import DiscoveredProject
from backend.ingestion.parser import read_source
from backend.schemas.contracts import ScannerSource
from backend.verifier.symbol_index import SymbolIndex
from backend.verifier.symbol_verifier import verify_source


class SymbolVerifierAnalyzer:
    """Repository-grounded hallucination checks (pillar = verify)."""

    name = "symbol-verifier"
    source = ScannerSource.SYMBOL_VERIFIER

    def available(self) -> AnalyzerStatus:
        return AnalyzerStatus(name=self.name, available=True, detail="built-in AST symbol index")

    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        index = SymbolIndex.build(project.root, project=project)
        findings: list[RawFinding] = []
        for path in project.python_files:
            rel = project.relative(path)
            try:
                source = read_source(path)
            except (OSError, ValueError):
                continue
            findings.extend(verify_source(index=index, rel_path=rel, source=source, root=project.root))
        return findings


__all__ = ["SymbolVerifierAnalyzer"]
