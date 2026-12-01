"""Frozen entry point for the CodeGuard engine sidecar.

Tauri launches this binary as ``codeguard-engine serve --host 127.0.0.1 --port 8000``.
The same executable keeps the whole CLI surface (``scan``, ``checkpoint``,
``audit-github``, ``mcp``, ``health``) so the desktop app and a terminal use one
engine.
"""

from __future__ import annotations

import multiprocessing
import os
import sys


def _prepare_frozen_runtime() -> None:
    """Make relative paths behave like the source checkout when frozen."""
    if not getattr(sys, "frozen", False):
        return
    bundle_dir = os.path.dirname(sys.executable)
    os.environ.setdefault("CODEGUARD_FROZEN", "1")
    # The sidecar is spawned by Tauri with an arbitrary cwd; pin the default
    # database beside the executable so state survives restarts.
    if "CODEGUARD_DB" not in os.environ:
        os.environ["CODEGUARD_DB"] = os.path.join(bundle_dir, "codeguard.db")


def main() -> None:
    _prepare_frozen_runtime()
    multiprocessing.freeze_support()

    from cli.main import app

    app()


if __name__ == "__main__":
    main()
