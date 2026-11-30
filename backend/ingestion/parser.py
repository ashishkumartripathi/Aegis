"""Safe Python source parsing.

Sources are only ever *parsed*, never imported, executed or evaluated.
"""

from __future__ import annotations

import ast
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

from backend.ingestion.discovery import MAX_FILE_BYTES


@dataclass
class ParsedModule:
    path: Path
    rel_path: str
    source: str = ""
    tree: ast.Module | None = None
    error: str | None = None
    line_count: int = 0

    @property
    def ok(self) -> bool:
        return self.tree is not None


@dataclass
class ModuleSymbols:
    functions: list[str] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, list[str]]:
        return {"functions": self.functions, "classes": self.classes, "imports": self.imports}


def read_source(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a text file respecting the per-file size limit and its encoding."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"file exceeds {max_bytes} bytes")
    try:
        with tokenize.open(path) as handle:  # honours PEP 263 coding cookies
            return handle.read()
    except (SyntaxError, UnicodeDecodeError):
        return path.read_bytes().decode("utf-8", errors="replace")


def safe_parse_source(source: str, filename: str = "<unknown>") -> tuple[ast.Module | None, str | None]:
    """Parse source into an AST, returning ``(tree, error)`` instead of raising."""
    try:
        return ast.parse(source, filename=filename), None
    except SyntaxError as exc:
        return None, f"SyntaxError: {exc.msg} (line {exc.lineno})"
    except (ValueError, MemoryError) as exc:  # null bytes, absurd nesting
        return None, f"ParseError: {type(exc).__name__}: {exc}"


def parse_file(path: Path, rel_path: str | None = None) -> ParsedModule:
    module = ParsedModule(path=path, rel_path=rel_path or path.name)
    try:
        source = read_source(path)
    except (OSError, ValueError) as exc:
        module.error = f"ReadError: {exc}"
        return module
    module.source = source
    module.line_count = source.count("\n") + (0 if source.endswith("\n") else 1)
    module.tree, module.error = safe_parse_source(source, filename=str(path))
    return module


def extract_symbols(tree: ast.AST) -> ModuleSymbols:
    """Collect top-level function/class/import names (context only, no execution)."""
    symbols = ModuleSymbols()
    for node in tree.body if isinstance(tree, ast.Module) else []:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.functions.append(node.name)
        elif isinstance(node, ast.ClassDef):
            symbols.classes.append(node.name)
        elif isinstance(node, ast.Import):
            symbols.imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            symbols.imports.append(node.module or "")
    return symbols
