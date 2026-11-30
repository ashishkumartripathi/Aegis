"""Repository symbol index built from the AST - never by importing anything.

``ast.parse`` gives us every class, function, async function, method, module
level constant and ``__all__`` export without executing a single line of the
target code, which is the only safe way to answer "does this name exist here?".
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from backend.ingestion.discovery import discover
from backend.ingestion.parser import read_source
from backend.verifier.dependencies import STDLIB_MODULES, DeclaredDependencies, parse_declared_dependencies

# Guards against pathological repositories in the Verify engine's fast path.
MAX_INDEX_FILES = 4000
MAX_SOURCE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class ModuleSymbols:
    """Every name a module defines at its top level."""

    module: str
    path: str
    is_package: bool = False
    classes: dict[str, int] = field(default_factory=dict)
    functions: dict[str, int] = field(default_factory=dict)
    constants: dict[str, int] = field(default_factory=dict)
    exports: tuple[str, ...] = ()
    submodules: tuple[str, ...] = ()

    @property
    def names(self) -> dict[str, int]:
        merged: dict[str, int] = {}
        merged.update(self.constants)
        merged.update(self.functions)
        merged.update(self.classes)
        return merged

    def has(self, name: str) -> bool:
        return name in self.names or name in self.exports or name in self.submodules

    def closest(self, name: str, limit: int = 3) -> list[str]:
        """Nearest *usable* names, ordered so callables outrank constants.

        A suggestion is only helpful if the developer could actually call it, so
        classes/functions/exports are preferred on ties and private or dunder
        names never appear.
        """
        import difflib

        ordered: list[str] = []
        for group in (self.classes, self.functions, self.exports, self.submodules, self.constants):
            for candidate in (group if not isinstance(group, dict) else group.keys()):
                if candidate.startswith("_") or candidate in ordered:
                    continue
                ordered.append(candidate)
        if not ordered:
            return []

        scored = [
            (difflib.SequenceMatcher(None, name.lower(), candidate.lower()).ratio(), index, candidate)
            for index, candidate in enumerate(ordered)
        ]
        scored = [item for item in scored if item[0] >= 0.3]
        scored.sort(key=lambda item: (-item[0], item[1]))
        picks = [candidate for _ratio, _index, candidate in scored[:limit]]
        return picks or ordered[:limit]


@dataclass
class SymbolIndex:
    root: Path
    modules: dict[str, ModuleSymbols] = field(default_factory=dict)
    top_level: frozenset[str] = frozenset()
    declared: DeclaredDependencies = field(default_factory=DeclaredDependencies)
    files_indexed: int = 0
    truncated: bool = False
    _declared_by_dir: dict[str, DeclaredDependencies] = field(default_factory=dict, repr=False)

    # -- dependency context --------------------------------------------------
    def declared_in(self, rel_dir: str) -> DeclaredDependencies:
        """Manifests visible to a file in ``rel_dir`` (nearest first, up to root).

        A file inside ``fixtures/app`` is governed by ``fixtures/app/requirements.txt``,
        not by the repository root manifest, so scanning a monorepo does not
        mislabel every sub-project import as undeclared.
        """
        cached = self._declared_by_dir.get(rel_dir)
        if cached is not None:
            return cached

        modules: set[str] = set()
        sources: list[str] = []
        parts = [part for part in rel_dir.replace("\\", "/").split("/") if part]
        for depth in range(len(parts), -1, -1):
            directory = self.root.joinpath(*parts[:depth])
            found = parse_declared_dependencies(directory)
            modules.update(found.modules)
            sources.extend(f"{'/'.join(parts[:depth]) or '.'}/{item}" for item in found.sources)
        merged = DeclaredDependencies(frozenset(modules), tuple(sources))
        self._declared_by_dir[rel_dir] = merged
        return merged

    # -- construction --------------------------------------------------------
    @classmethod
    def build(
        cls,
        root: Path | str,
        *,
        declared: DeclaredDependencies | None = None,
        project=None,
    ) -> SymbolIndex:
        root = Path(root).resolve()
        if project is None:
            project = discover(root)
        modules: dict[str, ModuleSymbols] = {}
        truncated = False

        for path in project.python_files[:MAX_INDEX_FILES]:
            rel = project.relative(path)
            try:
                if path.stat().st_size > MAX_SOURCE_BYTES:
                    continue
                source = read_source(path)
            except (OSError, ValueError):
                continue
            parsed = parse_module_symbols(rel, source)
            if parsed is not None:
                modules[parsed.module] = parsed
        if len(project.python_files) > MAX_INDEX_FILES:
            truncated = True

        top_level: set[str] = set()
        for name in modules:
            top_level.add(name.split(".")[0])

        # Fill in each package's direct children so `from pkg import sub` resolves.
        children: dict[str, set[str]] = {}
        for name in modules:
            parts = name.split(".")
            for depth in range(1, len(parts)):
                parent = ".".join(parts[:depth])
                children.setdefault(parent, set()).add(parts[depth])

        finalised: dict[str, ModuleSymbols] = {}
        for name, symbols in modules.items():
            finalised[name] = ModuleSymbols(
                module=symbols.module,
                path=symbols.path,
                is_package=symbols.is_package,
                classes=symbols.classes,
                functions=symbols.functions,
                constants=symbols.constants,
                exports=symbols.exports,
                submodules=tuple(sorted(children.get(name, set()))),
            )

        return cls(
            root=root,
            modules=finalised,
            top_level=frozenset(top_level),
            declared=declared if declared is not None else parse_declared_dependencies(root),
            files_indexed=len(finalised),
            truncated=truncated,
        )

    # -- queries -------------------------------------------------------------
    def module_path(self, rel_path: str) -> str:
        """Dotted module name for a repository-relative POSIX path."""
        cleaned = rel_path.replace("\\", "/").lstrip("./")
        if cleaned.endswith(".py"):
            cleaned = cleaned[:-3]
        parts = [part for part in cleaned.split("/") if part]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts)

    def resolve(self, module: str, *, rel_dir: str = "") -> tuple[str, ModuleSymbols | None]:
        """Classify a dotted module name as it would resolve for a given file.

        Returns ``(kind, symbols)`` where kind is ``local``, ``stdlib``,
        ``declared`` or ``unknown``. Local wins over everything else, because a
        repository file shadows a same-named package at runtime.

        ``rel_dir`` is the repository-relative directory of the importing file.
        A script run from inside a subdirectory has that subdirectory on
        ``sys.path``, so ``from database import X`` in ``app/service.py`` must
        also be tried as ``app.database`` - otherwise every sibling-import
        project looks like a hallucination.
        """
        if not module:
            return "unknown", None
        direct = self.modules.get(module)
        if direct is not None:
            return "local", direct

        # `import backend.agent.planner` resolves exactly; a package prefix that
        # exists locally but whose leaf does not is *not* local, so the caller can
        # report the wrong path instead of silently accepting it.
        top = module.split(".")[0]
        if top in self.top_level:
            return "local", None

        package = ".".join(part for part in rel_dir.replace("\\", "/").split("/") if part)
        if package:
            sibling = f"{package}.{module}"
            if sibling in self.modules:
                return "local", self.modules[sibling]

        if module in STDLIB_MODULES or top in STDLIB_MODULES:
            return "stdlib", None
        if self.declared_in(rel_dir).contains(top):
            return "declared", None
        return "unknown", None

    def package_for(self, rel_path: str) -> str:
        """Dotted name of the package containing ``rel_path``."""
        module = self.module_path(rel_path)
        if not module:
            return ""
        if rel_path.replace("\\", "/").endswith("/__init__.py") or rel_path.replace("\\", "/") == "__init__.py":
            return module
        return module.rsplit(".", 1)[0] if "." in module else ""


def _module_name_from_rel(rel_path: str) -> tuple[str, bool]:
    cleaned = rel_path.replace("\\", "/").lstrip("./")
    is_package = cleaned.endswith("__init__.py")
    if cleaned.endswith(".py"):
        cleaned = cleaned[:-3]
    parts = [part for part in cleaned.split("/") if part]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts), is_package


def _target_names(node: ast.Assign | ast.AnnAssign) -> list[str]:
    targets: list[ast.expr] = []
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    else:
        targets = [node.target]
    names: list[str] = []
    for target in targets:
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                if isinstance(element, ast.Name):
                    names.append(element.id)
    return names


def _literal_exports(node: ast.Assign | ast.AnnAssign) -> tuple[str, ...] | None:
    value = node.value
    if isinstance(value, (ast.List, ast.Tuple)):
        collected = []
        for element in value.elts:
            if isinstance(element, ast.Constant) and isinstance(element.value, str):
                collected.append(element.value)
            else:
                return None
        return tuple(collected)
    return None


def parse_module_symbols(rel_path: str, source: str) -> ModuleSymbols | None:
    """Top-level symbol table for one file. Returns None when it does not parse."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except (SyntaxError, ValueError, RecursionError):
        return None

    module, is_package = _module_name_from_rel(rel_path)
    classes: dict[str, int] = {}
    functions: dict[str, int] = {}
    constants: dict[str, int] = {}
    exports: tuple[str, ...] = ()

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            classes[node.name] = node.lineno
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions[node.name] = node.lineno
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for name in _target_names(node):
                if name == "__all__":
                    literal = _literal_exports(node)
                    if literal is not None:
                        exports = literal
                    continue
                # UPPER_CASE assignments are module-level constants; other names are
                # still public attributes, but only constants are quoted as such.
                if name.isupper() or name.startswith("_"):
                    constants[name] = node.lineno
                else:
                    constants[name] = node.lineno
        elif isinstance(node, ast.Import):
            # `import x` at module scope binds `x` as an attribute of this module.
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                constants.setdefault(bound, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                constants.setdefault(alias.asname or alias.name, node.lineno)
        elif isinstance(node, (ast.If, ast.Try)):
            # `if TYPE_CHECKING:` / try-import blocks still export names at runtime
            # in the common case; collect them so guards do not look like typos.
            for inner in ast.walk(node):
                if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.setdefault(inner.name, inner.lineno)
                elif isinstance(inner, ast.ClassDef):
                    classes.setdefault(inner.name, inner.lineno)

    return ModuleSymbols(
        module=module,
        path=rel_path,
        is_package=is_package,
        classes=classes,
        functions=functions,
        constants=constants,
        exports=exports,
    )


__all__ = ["ModuleSymbols", "SymbolIndex", "parse_module_symbols"]
