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

# macOS only: the OpenSSL dylibs whose top-level slot PyInstaller may hand to the
# wrong provider.
#
# `cryptography` 50 publishes no macOS x86_64 wheel, so macos-15-intel compiles it
# from source against the runner's Homebrew OpenSSL (3.5+, which exports
# `SSL_get0_group_name`). PyInstaller then merges its TOC with the rule that a
# discovered `DEPENDENCY` entry outranks the `BINARY` a package shipped, so an
# older `libssl.3.dylib` reached from another extension can take the top-level
# slot. The frozen engine died at `import cryptography` with
#
#     Symbol not found: _SSL_get0_group_name
#     Expected in: .../_MEI.../libssl.3.dylib
#
# The generated spec below re-points those slots to the library the extension
# actually links against, after every merge has already happened.
OPENSSL_LIBS = ("libssl.3.dylib", "libcrypto.3.dylib")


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


def _otool_imports(binary: Path) -> list[str]:
    """Return the install names `otool -L` reports, i.e. what the loader binds."""
    output = subprocess.run(
        ["otool", "-L", str(binary)], capture_output=True, text=True, check=True
    ).stdout
    names = []
    for line in output.splitlines()[1:]:
        name = line.strip().split(" (")[0].strip()
        if name:
            names.append(name)
    return names


def _otool_rpaths(binary: Path) -> list[str]:
    """Return the LC_RPATH entries needed to expand `@rpath/...` install names."""
    output = subprocess.run(
        ["otool", "-l", str(binary)], capture_output=True, text=True, check=True
    ).stdout
    rpaths: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("path ") and " (offset " in stripped:
            rpaths.append(stripped.split()[1])
    return rpaths


def _expand_install_name(name: str, binary: Path, rpaths: list[str]) -> Path | None:
    """Resolve an install name to a file on disk, following `@rpath` if needed."""
    loader_dir = binary.parent
    if name.startswith("@rpath/"):
        tail = name[len("@rpath/") :]
        for rpath in rpaths:
            base = rpath.replace("@loader_path", str(loader_dir)).replace(
                "@executable_path", str(loader_dir)
            )
            candidate = Path(base) / tail
            if candidate.exists():
                return candidate
        return None
    if name.startswith("@loader_path/"):
        candidate = loader_dir / name[len("@loader_path/") :]
        return candidate if candidate.exists() else None
    candidate = Path(name)
    return candidate if candidate.exists() else None


def _brew_openssl_lib() -> Path | None:
    """Fallback prefix for OpenSSL when the extension's install names are stale."""
    prefix = os.environ.get("OPENSSL_DIR")
    if prefix:
        lib = Path(prefix) / "lib"
        if lib.is_dir():
            return lib
    try:
        result = subprocess.run(
            ["brew", "--prefix", "openssl@3"], capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    lib = Path(result.stdout.strip()) / "lib"
    return lib if lib.is_dir() else None


def _openssl_overrides() -> dict[str, str]:
    """Map `libssl.3.dylib` / `libcrypto.3.dylib` to the copies to bundle.

    Empty off macOS, where PyInstaller already resolves these from the wheel it
    installed and the system loader has no competing copy.
    """
    if platform.system() != "Darwin":
        return {}

    try:
        import cryptography
    except ImportError:
        return {}

    extension = (
        Path(cryptography.__file__).parent / "hazmat" / "bindings" / "_rust.abi3.so"
    )
    fallback = _brew_openssl_lib()
    overrides: dict[str, str] = {}

    if extension.exists():
        try:
            imports, rpaths = _otool_imports(extension), _otool_rpaths(extension)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[sidecar] otool failed on {extension.name}: {exc}", flush=True)
            imports, rpaths = [], []
        for name in imports:
            base = Path(name).name
            if base not in OPENSSL_LIBS:
                continue
            resolved = _expand_install_name(name, extension, rpaths)
            if resolved is None and fallback is not None:
                candidate = fallback / base
                resolved = candidate if candidate.exists() else None
            if resolved is not None:
                overrides[base] = str(resolved)
            else:
                print(f"[sidecar] could not resolve {name} for {extension.name}")

    if not overrides and fallback is not None:
        # No dylib dependency at all (statically linked extension): nothing to fix.
        for base in OPENSSL_LIBS:
            candidate = fallback / base
            if candidate.exists():
                overrides[base] = str(candidate)

    for base, path in sorted(overrides.items()):
        print(f"[sidecar] openssl {base} -> {path}", flush=True)
    if not overrides:
        print("[sidecar] no OpenSSL overrides needed", flush=True)
    return overrides


def _spec_source(triple: str, overrides: dict[str, str]) -> str:
    """Render the PyInstaller spec for one target triple.

    A spec file (rather than the CLI) is required because the macOS OpenSSL fix
    has to edit `Analysis.binaries` in place: PyInstaller's TOC merging gives a
    discovered `DEPENDENCY` entry priority over a `BINARY` supplied up front, so
    `--add-binary` cannot win that slot. The rewrite runs after the merge.
    """
    name = f"aegis-engine-{triple}"
    datas = []
    for relative in DATA_FILES:
        source = REPO_ROOT / relative
        if source.exists():
            datas.append((str(source), "."))

    lines = [
        "# -*- coding: utf-8 -*-",
        '"""Generated by desktop/build_sidecar.py. Edit that script, not this file."""',
        "import os",
        "",
        "from PyInstaller.utils.hooks import collect_submodules",
        "",
        f"ENTRY = {str(DESKTOP_DIR / 'engine_entry.py')!r}",
        f"NAME = {name!r}",
        f"PATHEX = {str(REPO_ROOT)!r}",
        f"PACKAGES = {list(COLLECT_SUBMODULES)!r}",
        f"HIDDEN_IMPORTS = {list(HIDDEN_IMPORTS)!r}",
        f"EXCLUDES = {list(EXCLUDES)!r}",
        f"DATAS = {datas!r}",
        f"OPENSSL_OVERRIDES = {overrides!r}",
        "",
        "hiddenimports = list(HIDDEN_IMPORTS)",
        "for _package in PACKAGES:",
        "    hiddenimports += collect_submodules(_package)",
        "",
        "a = Analysis(",
        "    [ENTRY],",
        "    pathex=[PATHEX],",
        "    binaries=[],",
        "    datas=DATAS,",
        "    hiddenimports=hiddenimports,",
        "    hookspath=[],",
        "    runtime_hooks=[],",
        "    excludes=EXCLUDES,",
        "    noarchive=False,",
        ")",
        "",
        "# macOS: pin the OpenSSL copies that `cryptography`'s extension was linked",
        "# against. This runs after PyInstaller has merged hook, input and discovered",
        "# binaries, so it has the last word on what occupies the top-level slot.",
        "if OPENSSL_OVERRIDES:",
        "    _patched = []",
        "    for _dest, _src, _type in a.binaries:",
        "        _override = OPENSSL_OVERRIDES.get(os.path.basename(_dest))",
        "        if _override:",
        "            print('[spec] %s: %s -> %s' % (_dest, _src, _override))",
        "            _patched.append((_dest, _override, _type))",
        "        else:",
        "            _patched.append((_dest, _src, _type))",
        "    a.binaries = _patched",
        "",
        "pyz = PYZ(a.pure)",
        "",
        "exe = EXE(",
        "    pyz,",
        "    a.scripts,",
        "    a.binaries,",
        "    a.datas,",
        "    [],",
        "    name=NAME,",
        "    debug=False,",
        "    bootloader_ignore_signals=False,",
        "    strip=False,",
        "    upx=False,",
        "    runtime_tmpdir=None,",
        "    console=True,",
        "    disable_windowed_traceback=False,",
        "    argv_emulation=False,",
        "    target_arch=None,",
        "    codesign_identity=None,",
        "    entitlements_file=None,",
        ")",
    ]
    return "\n".join(lines) + "\n"


def _write_spec(triple: str, overrides: dict[str, str]) -> Path:
    spec = WORK_DIR / "spec" / f"aegis-engine-{triple}.spec"
    spec.parent.mkdir(parents=True, exist_ok=True)
    spec.write_text(_spec_source(triple, overrides), encoding="utf-8")
    return spec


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

    spec = _write_spec(triple, _openssl_overrides())
    print(f"[sidecar] spec     : {spec}", flush=True)

    # The spec owns name/onefile/console/datas/hidden imports, so they are not
    # repeated here; only the paths and the cache reset stay on the command line.
    command = [
        args.python,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(BINARIES_DIR),
        "--workpath",
        str(WORK_DIR / "work"),
        str(spec),
    ]
    subprocess.run(command, check=True, cwd=str(REPO_ROOT))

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
