"""Verify engine: repository-grounded hallucination detection."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from backend.verifier import (
    SymbolIndex,
    parse_declared_dependencies,
    verify_repository,
    verify_source,
)
from backend.verifier.symbol_index import parse_module_symbols
from backend.verifier.symbol_verifier import (
    CATEGORY,
    RULE_MISSING_ATTRIBUTE,
    RULE_MISSING_SYMBOL,
    RULE_UNKNOWN_MODULE,
)

HALLUCINATION_SAMPLE = Path(__file__).resolve().parents[2] / "fixtures" / "hallucination_sample"


# ---------------------------------------------------------------------------
# index
# ---------------------------------------------------------------------------
def test_index_collects_classes_functions_constants_and_exports() -> None:
    source = (
        "import os\n"
        "\n"
        "__all__ = ['Widget']\n"
        "TIMEOUT = 5\n"
        "\n"
        "class Widget:\n"
        "    pass\n"
        "\n"
        "def build():\n"
        "    return Widget()\n"
        "\n"
        "async def rebuild():\n"
        "    return None\n"
    )
    symbols = parse_module_symbols("pkg/widgets.py", source)
    assert symbols is not None
    assert symbols.module == "pkg.widgets"
    assert symbols.is_package is False
    assert set(symbols.classes) == {"Widget"}
    assert set(symbols.functions) == {"build", "rebuild"}
    assert "TIMEOUT" in symbols.constants
    assert "os" in symbols.constants  # a module-level import is an attribute too
    assert symbols.exports == ("Widget",)


def test_index_marks_packages_and_links_submodules(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "core.py").write_text("def run():\n    return 1\n", encoding="utf-8")

    index = SymbolIndex.build(tmp_path)
    assert index.modules["pkg"].is_package is True
    assert "core" in index.modules["pkg"].submodules
    assert index.resolve("pkg.core")[0] == "local"
    assert index.resolve("pkg.core")[1] is not None


def test_declared_dependencies_are_normalized(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "# comment\nPyYAML>=6.0\nrequests==2.31.0\nuvicorn[standard]>=0.27\n", encoding="utf-8"
    )
    declared = parse_declared_dependencies(tmp_path)
    assert "yaml" in declared.modules  # PyYAML -> yaml alias
    assert "requests" in declared.modules
    assert "uvicorn" in declared.modules  # extras stripped


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def sample_report():
    return verify_repository(HALLUCINATION_SAMPLE)


def test_reports_the_invented_local_symbol(sample_report) -> None:
    hits = [
        finding
        for finding in sample_report.findings
        if finding.evidence.file_path == "service.py"
        and finding.evidence.rule_id == RULE_MISSING_SYMBOL
        and "UserAuthenticationManager" in finding.title
    ]
    assert hits, [f.title for f in sample_report.findings]
    finding = hits[0]
    assert finding.pillar == "verify"
    assert finding.category == CATEGORY
    assert finding.severity.value == "high"
    assert finding.confidence.value == "high"
    assert finding.source.value == "symbol-verifier"
    # Evidence names the closest real symbols so the fix is obvious.
    assert "Database" in finding.description or "get_connection" in finding.description
    assert finding.evidence.start_line == 17


def test_reports_missing_symbol_and_missing_attribute(sample_report) -> None:
    rules = {finding.evidence.rule_id for finding in sample_report.findings}
    assert RULE_MISSING_SYMBOL in rules
    assert RULE_MISSING_ATTRIBUTE in rules

    attribute = next(
        finding
        for finding in sample_report.findings
        if finding.evidence.rule_id == RULE_MISSING_ATTRIBUTE
    )
    assert "close_pool" in attribute.title


def test_valid_imports_and_controls_are_not_flagged(sample_report) -> None:
    flagged_lines = {
        finding.evidence.start_line
        for finding in sample_report.findings
        if finding.evidence.file_path == "service.py"
    }
    # os / sqlite3 / pathlib / requests / database.Database / models.User are real.
    assert 10 not in flagged_lines  # import os
    assert 12 not in flagged_lines  # from pathlib import Path
    assert 14 not in flagged_lines  # import requests (declared)
    assert 16 not in flagged_lines  # import database (local, real)
    # Line 18 mixes real names (Session, User) with one invented one (Account),
    # so it must be flagged for Account only - never for the valid names beside it.
    account_hits = [
        finding
        for finding in sample_report.findings
        if finding.evidence.start_line == 18 and "Account" in finding.title
    ]
    assert account_hits
    titles = " ".join(finding.title for finding in sample_report.findings)
    assert "requests" not in titles
    assert "'Path'" not in titles
    assert "'User'" not in titles
    assert "'Session'" not in titles
    assert "'Database'" not in titles


def test_only_the_verify_pillar_is_produced(sample_report) -> None:
    assert sample_report.findings
    assert {finding.pillar for finding in sample_report.findings} == {"verify"}
    assert sample_report.files_verified == 3


def test_unknown_module_is_low_severity(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import definitely_not_a_package\n", encoding="utf-8")
    report = verify_repository(tmp_path)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.evidence.rule_id == RULE_UNKNOWN_MODULE
    assert finding.severity.value == "low"  # could be an undeclared dependency


def test_broken_local_path_is_high_severity(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app.py").write_text("from pkg.missing import thing\n", encoding="utf-8")
    report = verify_repository(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].evidence.rule_id == RULE_UNKNOWN_MODULE
    assert report.findings[0].severity.value == "high"


def test_sibling_module_resolves_from_its_own_directory(tmp_path: Path) -> None:
    """`from database import x` inside app/ means app/database.py, not a hallucination."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "database.py").write_text("def connect():\n    return None\n", encoding="utf-8")
    (tmp_path / "app" / "service.py").write_text(
        "from database import connect\n\n\ndef go():\n    return connect()\n", encoding="utf-8"
    )
    report = verify_repository(tmp_path)
    assert report.findings == []


def test_relative_imports_are_resolved_or_ignored(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "pkg" / "models.py").write_text("class Thing:\n    pass\n", encoding="utf-8")
    (tmp_path / "pkg" / "service.py").write_text(
        "from .models import Thing\nfrom .models import Nope\n", encoding="utf-8"
    )
    report = verify_repository(tmp_path)
    titles = [finding.title for finding in report.findings]
    assert any("Nope" in title for title in titles)
    assert not any("'Thing'" in title for title in titles)


def test_unparseable_file_is_skipped_without_crashing(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    report = verify_repository(tmp_path)
    assert report.findings == []


def test_verification_is_fast_per_file(tmp_path: Path) -> None:
    body = "import os\nimport json\nfrom pathlib import Path\n" + "\n".join(
        f"def fn_{index}():\n    return os.getcwd()" for index in range(60)
    )
    (tmp_path / "big.py").write_text(body, encoding="utf-8")
    index = SymbolIndex.build(tmp_path)

    started = time.perf_counter()
    verify_source(index=index, rel_path="big.py", source=body, root=tmp_path)
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert elapsed_ms < 100, f"verification took {elapsed_ms:.1f} ms per file"


def test_verify_source_rejects_nothing_outside_the_root(sample_report) -> None:
    for finding in sample_report.findings:
        assert not finding.evidence.file_path.startswith(("/", ".."))
        assert "\\" not in finding.evidence.file_path
