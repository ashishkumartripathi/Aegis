"""Model Context Protocol surface for CodeGuard AI."""

from backend.codeguard.mcp_server import TOOL_NAMES, build_server, list_tool_names, main

__all__ = ["TOOL_NAMES", "build_server", "list_tool_names", "main"]
