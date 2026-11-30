"""Declared-dependency discovery for the Verify engine.

An import is only "unverified" when it cannot be explained by *any* of three
sources: the repository's own modules, the Python standard library, or a
dependency the project actually declares. This module owns the second and third
source so the symbol verifier stays a pure AST walker.

Everything is parsed from files on disk - nothing is imported or executed, and
no package index is contacted.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

STDLIB_MODULES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", frozenset()))

# Distribution name -> import name, only where the two genuinely differ. Without
# these, vendored manifests would produce false positives on perfectly valid code.
DISTRIBUTION_ALIASES: dict[str, str] = {
    "pyyaml": "yaml",
    "pillow": "pil",
    "python_dateutil": "dateutil",
    "python_dotenv": "dotenv",
    "beautifulsoup4": "bs4",
    "scikit_learn": "sklearn",
    "pyjwt": "jwt",
    "attrs": "attr",
    "protobuf": "google",
    "grpcio": "grpc",
    "psycopg2_binary": "psycopg2",
    "opencv_python": "cv2",
    "pip_audit": "pip_audit",
    "python_magic": "magic",
    "msgpack_python": "msgpack",
    "typing_extensions": "typing_extensions",
}

REQUIREMENTS_GLOB = "requirements*.txt"
MANIFEST_FILENAMES = ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg")

_SPECIFIER = re.compile(r"[<>=!~;\[\s].*$")
_QUOTED = re.compile(r"""["']([A-Za-z0-9_.\-]{2,80})["']""")


def normalize_distribution(name: str) -> str:
    """Reduce a requirement/distribution name to a plausible import name."""
    cleaned = name.strip().strip("\"'").strip()
    if not cleaned or cleaned.startswith(("#", "-")):
        return ""
    cleaned = _SPECIFIER.sub("", cleaned)
    cleaned = cleaned.split(";")[0].strip()
    if not cleaned:
        return ""
    lowered = cleaned.lower().replace("-", "_").replace(".", "_")
    return DISTRIBUTION_ALIASES.get(lowered, lowered)


@dataclass(frozen=True)
class DeclaredDependencies:
    """Import names the project claims to depend on, plus provenance."""

    modules: frozenset[str]
    sources: tuple[str, ...] = ()

    def contains(self, top_level: str) -> bool:
        return top_level.lower().replace("-", "_") in self.modules


EMPTY = DeclaredDependencies(frozenset(), ())


def _parse_requirements(text: str) -> set[str]:
    names: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if "://" in line:  # bare URL / VCS requirement: no distribution name to learn
            continue
        name = normalize_distribution(line)
        if name:
            names.add(name)
    return names


def _parse_pyproject(text: str) -> set[str]:
    names: set[str] = set()
    try:
        import tomllib

        data = tomllib.loads(text)
    except Exception:  # noqa: BLE001 - a malformed manifest must not fail a scan
        return set(_QUOTED.findall(text))

    project = data.get("project") or {}
    for requirement in project.get("dependencies") or []:
        name = normalize_distribution(str(requirement))
        if name:
            names.add(name)
    for group in (project.get("optional-dependencies") or {}).values():
        for requirement in group or []:
            name = normalize_distribution(str(requirement))
            if name:
                names.add(name)
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    for section in ("dependencies", "dev-dependencies"):
        for key in (poetry.get(section) or {}):
            if str(key).lower() == "python":
                continue
            name = normalize_distribution(str(key))
            if name:
                names.add(name)
    return names


def _parse_pipfile(text: str) -> set[str]:
    names: set[str] = set()
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").lower()
            continue
        if section not in {"packages", "dev-packages"}:
            continue
        key = line.split("=", 1)[0].strip()
        name = normalize_distribution(key)
        if name:
            names.add(name)
    return names


def _parse_setup(text: str) -> set[str]:
    names: set[str] = set()
    for chunk in _QUOTED.findall(text):
        lowered = chunk.lower()
        if any(token in lowered for token in ("http", "license", "mit", "apache", ".txt", ".py")):
            continue
        if any(char in chunk for char in "<>=!~[]"):
            name = normalize_distribution(chunk)
            if name:
                names.add(name)
    return names


def parse_declared_dependencies(root: Path) -> DeclaredDependencies:
    """Collect import names declared by manifests directly under ``root``."""
    root = Path(root)
    modules: set[str] = set()
    sources: list[str] = []

    candidates: list[Path] = []
    try:
        candidates.extend(sorted(root.glob(REQUIREMENTS_GLOB)))
        for filename in MANIFEST_FILENAMES:
            candidate = root / filename
            if candidate.is_file():
                candidates.append(candidate)
    except OSError:
        return EMPTY

    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if path.name.endswith(".txt"):
            found = _parse_requirements(text)
        elif path.name == "pyproject.toml":
            found = _parse_pyproject(text)
        elif path.name == "Pipfile":
            found = _parse_pipfile(text)
        else:
            found = _parse_setup(text)
        if found:
            modules.update(found)
            sources.append(f"{path.name}: {len(found)} declared")

    if not modules:
        return DeclaredDependencies(frozenset(), tuple(sources))
    return DeclaredDependencies(frozenset(modules), tuple(sources))


__all__ = [
    "DISTRIBUTION_ALIASES",
    "DeclaredDependencies",
    "EMPTY",
    "MANIFEST_FILENAMES",
    "STDLIB_MODULES",
    "normalize_distribution",
    "parse_declared_dependencies",
]
