"""Model Context Protocol server for CodeGuard AI (stdio transport).

Agents call these five tools directly instead of shelling out and parsing text.
Every tool returns a JSON-serialisable dict and stays inside the same guardrails
as the CLI: offline-only mode blocks the remote audit, and no tool writes to disk
except checkpoint creation (which is the point of it).

SDK compatibility: ``mcp`` 1.x exposes ``FastMCP``; 2.x renamed the class to
``MCPServer`` and moved it. Both are imported through the same alias, and the
tools are plain module-level functions so they can be tested without a transport.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:  # mcp >= 1, < 2
    from mcp.server.fastmcp import FastMCP  # type: ignore[attr-defined]
    SDK_FLAVOUR = "fastmcp"
except Exception:  # noqa: BLE001 - mcp >= 2 renamed the class
    from mcp.server.mcpserver import MCPServer as FastMCP  # type: ignore[assignment]
    SDK_FLAVOUR = "mcpserver"

SERVER_NAME = "codeguard"
INSTRUCTIONS = (
    "CodeGuard AI verifies AI-written code. Use scan_workspace before claiming a change is "
    "safe, verify_python_import before adding a dependency or import, and "
    "create_vibe_checkpoint before a multi-file edit so the developer can roll back."
)

TOOL_NAMES = (
    "scan_workspace",
    "audit_github_repo",
    "verify_python_import",
    "create_vibe_checkpoint",
    "restore_vibe_checkpoint",
)


def _summarise(report) -> dict:
    counts: dict[str, int] = {}
    for finding in report.findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return {
        "scan_id": report.scan_id,
        "target_path": report.target_path,
        "source_type": getattr(report, "source_type", "local"),
        "repo_url": getattr(report, "repo_url", None),
        "files_scanned": report.metrics.files_scanned,
        "lines_scanned": report.metrics.lines_scanned,
        "duration_seconds": round(report.metrics.duration_seconds, 3),
        "findings_total": len(report.findings),
        "by_severity": counts,
        "top_findings": [
            {
                "rule_id": finding.evidence.rule_id,
                "severity": finding.severity.value,
                "pillar": getattr(finding, "pillar", "protect"),
                "location": f"{finding.evidence.file_path}:{finding.evidence.start_line}",
                "title": finding.title,
            }
            for finding in report.findings[:10]
        ],
    }


# ---------------------------------------------------------------------------
# Tools (module-level so tests can call them directly)
# ---------------------------------------------------------------------------
def scan_workspace(path: str = ".") -> dict:
    """Run the local Protect + Verify scan over a workspace folder and return a summary."""
    from backend.pipeline import run_scan
    from backend.schemas.contracts import ScanRequest
    from backend.storage.database import Database

    try:
        outcome = run_scan(ScanRequest(target_path=str(path), offline_only=True), Database())
    except Exception as exc:  # noqa: BLE001 - surface the reason to the agent
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, **_summarise(outcome.report)}


def audit_github_repo(repo_url: str, branch: str = "main") -> dict:
    """Clone a public or private GitHub repository and run the full audit (requires online mode)."""
    from backend.github import OfflineModeError
    from backend.github import audit_github_repo as _audit
    from backend.github.url import GitHubUrlError

    try:
        result = _audit(repo_url, branch=branch)
    except OfflineModeError as exc:
        return {"ok": False, "error": "offline_only", "message": str(exc)}
    except GitHubUrlError as exc:
        return {"ok": False, "error": "invalid_url", "message": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "ok": True,
        "repo_url": result.repo_url,
        "branch": result.branch,
        "agents_md": result.agents_md,
        **_summarise(result.report),
    }


def verify_python_import(module_name: str, workspace_path: str = ".") -> dict:
    """Check whether an import resolves to stdlib, a declared dependency, or local code."""
    from backend.verifier.dependencies import STDLIB_MODULES, parse_declared_dependencies
    from backend.verifier.symbol_index import SymbolIndex

    root = Path(workspace_path).expanduser()
    if not root.is_dir():
        return {"ok": False, "error": "workspace_path is not a directory"}
    top_level = module_name.split(".")[0].strip()
    if not top_level:
        return {"ok": False, "error": "module_name is required"}

    declared = parse_declared_dependencies(root.resolve())
    index = SymbolIndex.build(root.resolve(), declared=declared)
    kind, symbols = index.resolve(module_name)

    return {
        "ok": True,
        "module": module_name,
        "verdict": kind,
        "exists": kind in {"local", "stdlib", "declared"},
        "in_stdlib": module_name in STDLIB_MODULES or top_level in STDLIB_MODULES,
        "declared": declared.contains(top_level),
        "local_module": symbols.module if symbols else None,
        "symbols": sorted(symbols.names)[:20] if symbols else [],
        "hint": (
            "Import is safe to use."
            if kind in {"local", "stdlib", "declared"}
            else "Not in stdlib, manifests or local code - check the package name before writing it."
        ),
    }


def create_vibe_checkpoint(label: str = "", workspace_path: str = ".") -> dict:
    """Snapshot the workspace before a multi-file edit so the developer can roll back."""
    from backend.checkpoints import create_checkpoint
    from backend.storage.database import Database

    try:
        record = create_checkpoint(Database(), workspace_path, label)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, **record}


def restore_vibe_checkpoint(checkpoint_id: str, workspace_path: str = ".") -> dict:
    """Restore a workspace to a previously created checkpoint."""
    from backend.checkpoints import restore_checkpoint
    from backend.storage.database import Database

    try:
        result = restore_checkpoint(Database(), workspace_path, checkpoint_id)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, **result}


TOOL_FUNCTIONS = (
    scan_workspace,
    audit_github_repo,
    verify_python_import,
    create_vibe_checkpoint,
    restore_vibe_checkpoint,
)


def build_server():
    """Construct the MCP server with every tool registered."""
    server = FastMCP(SERVER_NAME, instructions=INSTRUCTIONS)
    for function in TOOL_FUNCTIONS:
        server.add_tool(function, name=function.__name__, description=function.__doc__)
    return server


def list_tool_names(server=None) -> list[str]:
    """Return the registered tool names.

    ``MCPServer.list_tools`` is a coroutine in mcp 2.x (and a plain call in 1.x),
    so this helper normalises both without forcing callers into an event loop.
    """
    import asyncio
    import inspect

    target = server or build_server()
    result = target.list_tools()
    if inspect.isawaitable(result):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            result = asyncio.run(result)
        else:  # pragma: no cover - called from async code
            raise RuntimeError("list_tool_names() cannot run inside an active event loop")
    return [getattr(tool, "name", "") for tool in result]


def main(argv: list[str] | None = None) -> int:
    """Entry point used by ``codeguard mcp``."""
    argv = sys.argv[1:] if argv is None else argv
    transport = "stdio"
    if "--transport" in argv:
        transport = argv[argv.index("--transport") + 1]
    server = build_server()
    if transport == "stdio":
        # stdout belongs to the protocol; any status text must go to stderr.
        print(f"codeguard mcp: {SDK_FLAVOUR} server ready on stdio", file=sys.stderr)
    server.run(transport)  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
