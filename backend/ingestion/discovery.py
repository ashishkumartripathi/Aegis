"""Secure filesystem discovery.

All target paths are canonicalised with ``Path.resolve()`` before use so that
``..`` segments, symlinks and null bytes cannot escape the repository root.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB: guards against memory spikes on minified blobs
MAX_FILES = 5000
MAX_WALK_DEPTH = 40

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "virtualenv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".eggs",
        ".idea",
        ".vscode",
        "dist",
        "build",
        "site-packages",
    }
)

EXCLUDED_DIR_SUFFIXES: tuple[str, ...] = (".egg-info",)

# Text files that may contain secrets but are not Python sources.
SECRET_SCAN_SUFFIXES: frozenset[str] = frozenset(
    {".py", ".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".txt", ".md", ".sh", ".pem", ".key"}
)
SECRET_SCAN_FILENAMES: frozenset[str] = frozenset(
    {".env", ".env.local", ".env.production", "Dockerfile", "docker-compose.yml", "settings.ini"}
)

DEPENDENCY_FILENAMES: tuple[str, ...] = ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg")
REQUIREMENTS_GLOB = "requirements*.txt"


class PathValidationError(ValueError):
    """Raised when a user supplied path is missing, malformed or unsafe."""


@dataclass(frozen=True)
class DiscoveredProject:
    root: Path
    python_files: tuple[Path, ...] = ()
    dependency_files: tuple[Path, ...] = ()
    secret_scan_files: tuple[Path, ...] = ()
    total_loc: int = 0
    skipped: tuple[tuple[str, str], ...] = ()
    truncated: bool = False

    @property
    def files_scanned(self) -> int:
        return len(self.python_files)

    def relative(self, path: Path | str) -> str:
        """Return a POSIX-style path relative to the repository root."""
        candidate = Path(path)
        try:
            rel = candidate.resolve().relative_to(self.root)
        except (ValueError, OSError):
            rel = Path(candidate.name)
        return rel.as_posix()


@dataclass
class _WalkState:
    skipped: list[tuple[str, str]] = field(default_factory=list)
    truncated: bool = False


def _reject_null_bytes(raw: str) -> None:
    if "\x00" in raw:
        raise PathValidationError("Path contains a null byte")


def validate_target_path(raw_path: str | os.PathLike[str]) -> Path:
    """Validate a user supplied scan target and return its canonical path.

    Raises ``PathValidationError`` for null bytes, empty input, non-existent
    paths, non-directories and unresolvable symlink loops.
    """
    if raw_path is None:
        raise PathValidationError("Target path is required")
    raw = str(raw_path)
    _reject_null_bytes(raw)
    raw = raw.strip()
    if not raw:
        raise PathValidationError("Target path is empty")

    candidate = Path(raw).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise PathValidationError(f"Target path does not exist: {raw}") from exc
    except OSError as exc:  # pragma: no cover - platform dependent
        raise PathValidationError(f"Target path cannot be resolved: {raw}") from exc

    if not resolved.is_dir():
        raise PathValidationError(f"Target path must be a directory: {resolved}")
    return resolved


def ensure_within_root(root: Path, candidate: Path | str) -> Path:
    """Return ``candidate`` canonicalised, guaranteeing it stays inside ``root``.

    This is the single chokepoint used before reading or writing any file that
    came from a request payload, a scanner result or a patch proposal.
    """
    raw = str(candidate)
    _reject_null_bytes(raw)
    root_resolved = root.resolve()
    try:
        target = (root_resolved / Path(raw)).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    except OSError as exc:  # pragma: no cover - platform dependent
        raise PathValidationError(f"Path cannot be resolved: {raw}") from exc

    try:
        target.relative_to(root_resolved)
    except ValueError as exc:
        raise PathValidationError(f"Path escapes repository root: {raw}") from exc
    return target


def _is_excluded_dir(name: str) -> bool:
    lowered = name.lower()
    if lowered in EXCLUDED_DIR_NAMES:
        return True
    return any(lowered.endswith(suffix) for suffix in EXCLUDED_DIR_SUFFIXES)


def _count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def _is_secret_scan_candidate(path: Path) -> bool:
    if path.name in SECRET_SCAN_FILENAMES:
        return True
    if path.suffix.lower() in SECRET_SCAN_SUFFIXES:
        return True
    return path.name.startswith(".env")


def discover(root: Path, max_files: int = MAX_FILES) -> DiscoveredProject:
    """Walk ``root`` exactly once and classify the files we care about."""
    root = root.resolve()
    state = _WalkState()
    python_files: list[Path] = []
    dependency_files: list[Path] = []
    secret_files: list[Path] = []
    total_loc = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        depth = len(current.relative_to(root).parts)
        dirnames[:] = sorted(d for d in dirnames if not _is_excluded_dir(d))
        if depth >= MAX_WALK_DEPTH:
            dirnames[:] = []
            continue

        for filename in sorted(filenames):
            path = current / filename
            try:
                stat = path.stat()
            except OSError:
                state.skipped.append((str(path), "unreadable"))
                continue

            if path.is_symlink():
                state.skipped.append((str(path), "symlink"))
                continue
            if stat.st_size > MAX_FILE_BYTES:
                state.skipped.append((str(path), f"size>{MAX_FILE_BYTES}"))
                continue

            if filename.endswith(".py"):
                if len(python_files) >= max_files:
                    state.truncated = True
                    continue
                python_files.append(path)
                secret_files.append(path)
                total_loc += _count_lines(path)
            elif filename in DEPENDENCY_FILENAMES or Path(filename).match(REQUIREMENTS_GLOB):
                dependency_files.append(path)
                if _is_secret_scan_candidate(path):
                    secret_files.append(path)
            elif _is_secret_scan_candidate(path):
                secret_files.append(path)

    return DiscoveredProject(
        root=root,
        python_files=tuple(python_files),
        dependency_files=tuple(dependency_files),
        secret_scan_files=tuple(secret_files),
        total_loc=total_loc,
        skipped=tuple(state.skipped),
        truncated=state.truncated,
    )
