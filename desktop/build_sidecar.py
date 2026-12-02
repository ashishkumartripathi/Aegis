#!/usr/bin/env python3
"""Freeze the Aegis engine into the Tauri sidecar binary.

Tauri refuses to bundle an ``externalBin`` that is missing, and the file name has
to carry the Rust target triple (``aegis-engine-<triple>[.exe]``). This script
is the single place that knows how to produce it, so a developer on Windows and a
GitHub runner on macOS build byte-identical layouts.

Usage
-----
    python desktop/build_sidecar.py                     # host triple auto-detected
    python desktop/build_sidecar.py --target aarch64-apple-darwin
    python desktop/build_sidecar.py --skip-smoke-test

The triple is read from ``rustc -vV`` (``host:``) by default, because that is the
same toolchain Tauri will compile with - an x86_64 Python on an arm64 host would
otherwise silently produce a sidecar the bundle cannot launch.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

DESKTOP_DIR = Path(__file__).resolve().parent
REPO_ROOT = DESKTOP_DIR.parent
BINARIES_DIR = DESKTOP_DIR / "src-tauri" / "binaries"
WORK_DIR = REPO_ROOT / "build" / "pyinstaller"

# Packages that are reached dynamically at runtime, so PyInstaller's static
# analysis cannot see them: uvicorn resolves its loop/protocol classes by import
# string, mcp and keyring and cryptography load backends by name, and alembic
# imports migration scripts from a path.
# First-party packages are collected explicitly. The frozen engine failed its
# health smoke test on macos-15-intel while executing `from cli.main import app`:
# PyInstaller's static analysis had bundled the entry module but not everything
# that module reaches at import time, so a submodule was absent from the archive.
# Collecting the whole tree costs a few MB and removes that entire failure class.
COLLECT_SUBMODULES = ("uvicorn", "mcp", "keyring", "cryptography", "alembic", "cli", "backend")

# `backend.api.main` is only referenced as the string "backend.api.main:app" that
# uvicorn imports, and the scanner adapters are probed with find_spec().
HIDDEN_IMPORTS = (
    "backend.api.main",
    "bandit",
    "libcst",
    "pip_audit",
)

# Bundled so an operator can run `alembic upgrade head` against the shipped
# engine; paths are absolute because --specpath relocates the relative base.
DATA_FILES = (
    "alembic.ini",
    "migrations",
)

EXCLUDES = ("tkinter", "pytest", "_pytest", "IPython", "matplotlib")


def _host_triple() -> str:
    """Ask rustc which triple it targets, falling back to the OS/arch guess."""
    try:
        output = subprocess.run(
            ["rustc", "-vV"], capture_output=True, text=True, timeout=60, check=True
        ).stdout
    except (OSError, subprocess.SubprocessError):
        output = ""
    for line in output.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()

    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(machine, machine)
    if system == "windows":
        return f"{arch}-pc-windows-msvc"
    if system == "darwin":
        return f"{arch}-apple-darwin"
    if system == "linux":
        return f"{arch}-unknown-linux-gnu"
    raise SystemExit(f"cannot infer a Rust target triple for {system}/{machine}; pass --target")


def sidecar_path(triple: str) -> Path:
    suffix = ".exe" if "windows" in triple else ""
    return BINARIES_DIR / f"aegis-engine-{triple}{suffix}"


def _pyinstaller_command(triple: str, python: str) -> list[str]:
    name = f"aegis-engine-{triple}"
    command = [
        python,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        name,
        "--distpath",
        str(BINARIES_DIR),
        "--workpath",
        str(WORK_DIR / "work"),
        "--specpath",
        str(WORK_DIR / "spec"),
        "--paths",
        str(REPO_ROOT),
    ]

    for package in COLLECT_SUBMODULES:
        command += ["--collect-submodules", package]
    for module in HIDDEN_IMPORTS:
        command += ["--hidden-import", module]
    for module in EXCLUDES:
        command += ["--exclude-module", module]
    for relative in DATA_FILES:
        source = REPO_ROOT / relative
        if source.exists():
            command += ["--add-data", f"{source}{os.pathsep}."]

    command.append(str(DESKTOP_DIR / "engine_entry.py"))
    return command


def _smoke_test(binary: Path) -> None:
    """`aegis-engine health` must exit 0 before the bundle is allowed to embed it.

    A frozen binary that cannot import its own scanner adapters still builds fine,
    so this is the only cheap proof the sidecar is actually alive.
    """
    print(f"[sidecar] smoke-testing {binary.name} ...", flush=True)
    result = subprocess.run(
        [str(binary), "health"],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(binary.parent),
    )
    if result.returncode != 0:
        sys.stderr.write(result.stdout[-4000:])
        sys.stderr.write(result.stderr[-4000:])
        raise SystemExit(f"frozen engine failed its health check (exit {result.returncode})")
    print("[sidecar] engine health ok", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", help="Rust target triple (default: rustc host)")
    parser.add_argument("--python", default=sys.executable, help="Interpreter to freeze")
    parser.add_argument(
        "--skip-smoke-test",
        action="store_true",
        help="Build only; do not execute the resulting binary",
    )
    args = parser.parse_args(argv)

    triple = args.target or _host_triple()
    binary = sidecar_path(triple)

    if shutil.which(args.python) is None and not Path(args.python).exists():
        raise SystemExit(f"python not found: {args.python}")

    BINARIES_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    (WORK_DIR / "spec").mkdir(parents=True, exist_ok=True)

    print(f"[sidecar] triple   : {triple}")
    print(f"[sidecar] output   : {binary}")
    print(f"[sidecar] python   : {args.python}", flush=True)

    subprocess.run(_pyinstaller_command(triple, args.python), check=True, cwd=str(REPO_ROOT))

    if not binary.exists():
        raise SystemExit(f"PyInstaller finished but {binary} is missing")

    size_mb = binary.stat().st_size / (1024 * 1024)
    print(f"[sidecar] built {binary.name} ({size_mb:.1f} MB)")

    if not args.skip_smoke_test:
        _smoke_test(binary)

    print("[sidecar] ready - run `npm run tauri build` inside desktop/ next")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
