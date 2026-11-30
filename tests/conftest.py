from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.schemas.contracts import (  # noqa: E402
    Confidence,
    Evidence,
    ScannerSource,
    Severity,
    UnifiedFinding,
)
from backend.storage.database import Database  # noqa: E402

VULNERABLE_SAMPLE = REPO_ROOT / "fixtures" / "vulnerable_sample"
CLEAN_SAMPLE = REPO_ROOT / "fixtures" / "clean_sample"
HALLUCINATION_SAMPLE = REPO_ROOT / "fixtures" / "hallucination_sample"


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def vulnerable_sample() -> Path:
    return VULNERABLE_SAMPLE


@pytest.fixture(scope="session")
def clean_sample() -> Path:
    return CLEAN_SAMPLE


@pytest.fixture(scope="session")
def hallucination_sample() -> Path:
    """Generated-looking code with invented symbols (Verify pillar)."""
    return HALLUCINATION_SAMPLE


@pytest.fixture
def project_copy(tmp_path: Path) -> Path:
    """A disposable copy of the vulnerable fixture (patches must never hit the repo)."""
    destination = tmp_path / "project"
    shutil.copytree(VULNERABLE_SAMPLE, destination)
    return destination


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(tmp_path / "codeguard-test.db")


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    """Function-scoped API client with an isolated SQLite file."""
    from fastapi.testclient import TestClient

    from backend.api.main import app

    monkeypatch.setenv("CODEGUARD_DB", str(tmp_path / "api.db"))
    with TestClient(app) as client:
        client.db_path = tmp_path / "api.db"  # type: ignore[attr-defined]
        yield client


@pytest.fixture
def make_finding():
    def _make(**overrides) -> UnifiedFinding:
        payload = {
            "finding_id": "finding-1",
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
                start_line=10,
                end_line=10,
                code_snippet="   10 | cursor.execute(f'SELECT 1 {x}')",
                rule_id="CG-SQLI",
                cwe_id="CWE-89",
            ),
        }
        payload.update(overrides)
        return UnifiedFinding(**payload)

    return _make
