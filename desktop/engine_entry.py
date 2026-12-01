"""Frozen entry point for the CodeGuard engine sidecar.

Tauri launches this binary as
``codeguard-engine serve --host 127.0.0.1 --port 8000 --parent-pid <tauri-pid>``.
The same executable keeps the whole CLI surface (``scan``, ``checkpoint``,
``audit-github``, ``mcp``, ``health``) so the desktop app and a terminal use one
engine.

Two jobs happen here before Typer sees argv:

1. pin the frozen runtime's working paths so the sidecar behaves like the source
   checkout (database beside the executable, never in the caller's cwd);
2. arm the parent-PID watchdog from ``CODEGUARD_PARENT_PID``.

``serve`` also declares ``--parent-pid`` itself, so the command-line form works.
:func:`start_parent_watchdog` is idempotent, which means arming it here from the
environment and again inside ``serve`` starts exactly one thread.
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


def _arm_parent_watchdog() -> None:
    """Exit with the host application instead of outliving it.

    A tray quit already stops the sidecar, but a forced kill (Task Manager, a
    crash, an installer replacing files) leaves the engine listening on
    ``127.0.0.1:8000`` with no owner. The watchdog closes that hole.
    """
    from backend.runtime.watchdog import start_parent_watchdog

    start_parent_watchdog()


def main() -> None:
    _prepare_frozen_runtime()
    multiprocessing.freeze_support()
    _arm_parent_watchdog()

    from cli.main import app

    app()


if __name__ == "__main__":
    main()
