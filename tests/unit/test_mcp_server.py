"""MCP surface: tool registration and the behaviour behind each tool."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.codeguard import mcp_server
from backend.codeguard.mcp_server import (
    TOOL_NAMES,
    build_server,
    create_vibe_checkpoint,
    list_tool_names,
    restore_vibe_checkpoint,
    scan_workspace,
    verify_python_import,
)


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path, monkeypatch) -> None:
    """The MCP tools build their own Database(): point it at a scratch file."""
    monkeypatch.setenv("CODEGUARD_DB", str(tmp_path / "mcp.db"))


def test_all_five_tools_are_registered() -> None:
    names = list_tool_names(build_server())
    assert len(names) == 5
    assert set(names) == set(TOOL_NAMES)


def test_tool_descriptions_are_present() -> None:
    server = build_server()
    result = server.list_tools()

    import asyncio
    import inspect

    tools = asyncio.run(result) if inspect.isawaitable(result) else result
    described = {tool.name: (tool.description or "") for tool in tools}
    assert all(len(text) > 20 for text in described.values()), described


def test_verify_python_import_knows_stdlib() -> None:
    result = verify_python_import("json")
    assert result["ok"] is True
    assert result["verdict"] == "stdlib"
    assert result["exists"] is True


def test_verify_python_import_reads_declared_manifests(project_copy: Path) -> None:
    result = verify_python_import("flask", str(project_copy))
    assert result["verdict"] in {"declared", "unknown"}
    assert result["declared"] is (result["verdict"] == "declared")


def test_verify_python_import_resolves_local_modules(project_copy: Path) -> None:
    result = verify_python_import("utils", str(project_copy))
    assert result["verdict"] == "local"
    assert result["local_module"] == "utils"
    assert result["symbols"]


def test_verify_python_import_flags_an_invented_package() -> None:
    result = verify_python_import("totally_made_up_package_xyz")
    assert result["verdict"] == "unknown"
    assert result["exists"] is False
    assert "not in stdlib" in result["hint"].lower()


def test_verify_python_import_rejects_a_missing_workspace(tmp_path: Path) -> None:
    result = verify_python_import("json", str(tmp_path / "nope"))
    assert result["ok"] is False


def test_scan_workspace_returns_a_summary(project_copy: Path) -> None:
    result = scan_workspace(str(project_copy))
    assert result["ok"] is True
    assert result["files_scanned"] >= 4
    assert result["findings_total"] > 0
    assert isinstance(result["by_severity"], dict)
    assert result["top_findings"][0]["location"]


def test_scan_workspace_reports_bad_paths_instead_of_raising() -> None:
    result = scan_workspace("/definitely/not/a/real/path")
    assert result["ok"] is False
    assert "error" in result


def test_checkpoint_tools_round_trip(project_copy: Path) -> None:
    created = create_vibe_checkpoint("mcp snapshot", str(project_copy))
    assert created["ok"] is True
    checkpoint_id = created["checkpoint_id"]

    before = (project_copy / "app.py").read_text(encoding="utf-8")
    (project_copy / "app.py").write_text("# broken by an agent\n", encoding="utf-8")

    restored = restore_vibe_checkpoint(checkpoint_id, str(project_copy))
    assert restored["ok"] is True
    assert restored["restored_files"] >= 4
    assert (project_copy / "app.py").read_text(encoding="utf-8") == before


def test_restore_reports_an_unknown_checkpoint(project_copy: Path) -> None:
    result = restore_vibe_checkpoint("cp_missing", str(project_copy))
    assert result["ok"] is False
    assert "CheckpointError" in result["error"]


def test_audit_tool_reports_offline_mode(monkeypatch) -> None:
    from backend.github import OfflineModeError

    def blocked(repo_url, branch="main"):
        raise OfflineModeError("set CODEGUARD_OFFLINE_ONLY=false")

    monkeypatch.setattr(mcp_server, "audit_github_repo", mcp_server.audit_github_repo)
    import backend.github as github_pkg

    monkeypatch.setattr(github_pkg, "audit_github_repo", blocked)

    result = mcp_server.audit_github_repo("https://github.com/acme/demo")
    assert result["ok"] is False
    assert result["error"] == "offline_only"


def test_audit_tool_reports_an_invalid_url() -> None:
    result = mcp_server.audit_github_repo("file:///etc/passwd")
    assert result["ok"] is False
    assert result["error"] == "invalid_url"


def test_building_the_server_twice_is_idempotent() -> None:
    first = list_tool_names(build_server())
    second = list_tool_names(build_server())
    assert first == second
