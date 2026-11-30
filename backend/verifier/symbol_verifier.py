"""Deterministic hallucination detector: does every referenced name exist?

The verifier answers one question per import, using only facts it can prove:

* local module + missing symbol        -> invented reference (high confidence)
* local module + missing attribute     -> invented attribute (medium confidence)
* local package + missing submodule    -> wrong local path (high confidence)
* module nothing can explain           -> undeclared/unknown import (low confidence)

Nothing is imported or executed, no model is consulted, and the cost is one
``ast.parse`` per file plus a dict lookup per import, which keeps a file well
under the 100 ms budget.
"""

from __future__ import annotations

import ast
import time
from dataclasses import dataclass
from pathlib import Path

from backend.analysis.base import RawFinding
from backend.ingestion.discovery import discover
from backend.ingestion.parser import read_source
from backend.intelligence.normalizer import normalize
from backend.schemas.contracts import (
    Confidence,
    ScannerSource,
    Severity,
    UnifiedFinding,
    VerificationReport,
)
from backend.verifier.dependencies import DeclaredDependencies
from backend.verifier.symbol_index import ModuleSymbols, SymbolIndex

CATEGORY = "unverified_api_reference"
RULE_MISSING_SYMBOL = "CG-SYMBOL"
RULE_MISSING_ATTRIBUTE = "CG-SYMBOLATTR"
RULE_UNKNOWN_MODULE = "CG-MODULE"


@dataclass(frozen=True)
class _Issue:
    rule_id: str
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    line: int
    extra: dict


def _resolve_from_module(node: ast.ImportFrom, index: SymbolIndex, rel_path: str) -> str | None:
    """Absolute dotted module for an ``ImportFrom``, or None when unresolvable."""
    if node.level == 0:
        return node.module or ""

    package = index.package_for(rel_path)
    parts = [part for part in package.split(".") if part]
    drop = node.level - 1
    if drop:
        if drop > len(parts):
            return None
        parts = parts[: len(parts) - drop]
    if node.module:
        parts.extend(part for part in node.module.split(".") if part)
    resolved = ".".join(parts)
    return resolved or None


def _missing_symbol_issue(node: ast.ImportFrom, alias: ast.alias, symbols: ModuleSymbols) -> _Issue:
    missing = alias.name
    closest = symbols.closest(missing)
    suggestion = (
        f" Did you mean {', '.join(closest)}?" if closest else " The module defines no comparable symbol."
    )
    defined = sorted(symbols.names)
    preview = ", ".join(defined[:8]) + (" …" if len(defined) > 8 else "")
    return _Issue(
        rule_id=RULE_MISSING_SYMBOL,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"'{missing}' is not defined in '{symbols.module}'",
        description=(
            f"`from {symbols.module} import {missing}` references a name that does not exist in "
            f"{symbols.path} (line {node.lineno}). The module's own AST defines: {preview or 'no public names'}."
            f"{suggestion} This import fails at load time, before any of your logic runs."
        ),
        line=node.lineno,
        extra={
            "module": symbols.module,
            "missing": missing,
            "closest": closest,
            "module_path": symbols.path,
            "kind": "missing_symbol",
        },
    )


def _missing_submodule_issue(node: ast.Import | ast.ImportFrom, target: str, closest: list[str]) -> _Issue:
    suggestion = f" Closest existing modules: {', '.join(closest)}." if closest else ""
    return _Issue(
        rule_id=RULE_UNKNOWN_MODULE,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"'{target}' does not exist in this repository",
        description=(
            f"`{target}` is imported at line {node.lineno}, and '{target.split('.')[0]}' is a local package, "
            f"but no module named '{target}' exists in the repository.{suggestion} A local import that points "
            "nowhere is a broken reference: it raises ModuleNotFoundError as soon as this file is imported."
        ),
        line=node.lineno,
        extra={"module": target, "closest": closest, "kind": "missing_submodule"},
    )


def _unknown_module_issue(
    node: ast.Import | ast.ImportFrom, target: str, declared_deps: DeclaredDependencies
) -> _Issue:
    declared = ", ".join(sorted(declared_deps.modules)[:6]) or "none declared"
    return _Issue(
        rule_id=RULE_UNKNOWN_MODULE,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        title=f"'{target}' is neither local, stdlib, nor a declared dependency",
        description=(
            f"`{target}` is imported at line {node.lineno} but it does not resolve to a module in this "
            f"repository, the Python standard library, or the packages declared in the project manifests "
            f"(known: {declared}). If the package is real, declare it in requirements.txt or pyproject.toml; "
            "if it is not, the name was invented."
        ),
        line=node.lineno,
        extra={"module": target, "kind": "unknown_module"},
    )


def _missing_attribute_issue(node: ast.Attribute, alias: str, symbols: ModuleSymbols) -> _Issue:
    closest = symbols.closest(node.attr)
    suggestion = f" Closest: {', '.join(closest)}." if closest else ""
    return _Issue(
        rule_id=RULE_MISSING_ATTRIBUTE,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title=f"'{alias}.{node.attr}' does not exist in '{symbols.module}'",
        description=(
            f"`{alias}.{node.attr}` is used at line {node.lineno}, and `{alias}` is the local module "
            f"{symbols.path}, but that module defines no attribute '{node.attr}'.{suggestion} This raises "
            "AttributeError on the first call."
        ),
        line=node.lineno,
        extra={
            "module": symbols.module,
            "missing": node.attr,
            "closest": closest,
            "kind": "missing_attribute",
        },
    )


def _rel_dir(rel_path: str) -> str:
    """Repository-relative directory of a file, in POSIX form."""
    cleaned = rel_path.replace("\\", "/")
    return cleaned.rsplit("/", 1)[0] if "/" in cleaned else ""


def _module_candidates(index: SymbolIndex, target: str, limit: int = 3) -> list[str]:
    import difflib

    return difflib.get_close_matches(target, sorted(index.modules), n=limit, cutoff=0.5)


def _check_imports(tree: ast.AST, index: SymbolIndex, rel_path: str) -> list[_Issue]:
    issues: list[_Issue] = []
    rel_dir = _rel_dir(rel_path)
    declared = index.declared_in(rel_dir)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            target = _resolve_from_module(node, index, rel_path)
            if target is None:
                continue  # an unresolvable relative import is not proof of a hallucination
            kind, symbols = index.resolve(target, rel_dir=rel_dir)
            if kind == "local" and symbols is not None:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    if not symbols.has(alias.name):
                        issues.append(_missing_symbol_issue(node, alias, symbols))
            elif kind == "local" and symbols is None:
                issues.append(_missing_submodule_issue(node, target, _module_candidates(index, target)))
            elif kind == "unknown" and target:
                issues.append(_unknown_module_issue(node, target, declared))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                kind, symbols = index.resolve(alias.name, rel_dir=rel_dir)
                if kind == "unknown":
                    issues.append(_unknown_module_issue(node, alias.name, declared))
                elif kind == "local" and symbols is None:
                    issues.append(
                        _missing_submodule_issue(node, alias.name, _module_candidates(index, alias.name))
                    )
    return issues


def _module_aliases(tree: ast.AST, index: SymbolIndex, rel_dir: str = "") -> dict[str, ModuleSymbols]:
    """Local module bindings introduced by ``import x`` / ``import x.y as z``."""
    aliases: dict[str, ModuleSymbols] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            kind, symbols = index.resolve(alias.name, rel_dir=rel_dir)
            if kind != "local" or symbols is None:
                continue
            bound = alias.asname or alias.name.split(".")[0]
            aliases.setdefault(bound, symbols)
    return aliases


def _check_attributes(tree: ast.AST, aliases: dict[str, ModuleSymbols]) -> list[_Issue]:
    if not aliases:
        return []
    issues: list[_Issue] = []
    seen: set[tuple[str, int, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
            continue
        symbols = aliases.get(node.value.id)
        if symbols is None:
            continue
        if symbols.has(node.attr):
            continue
        key = (node.value.id, node.lineno, node.attr)
        if key in seen:
            continue
        seen.add(key)
        issues.append(_missing_attribute_issue(node, node.value.id, symbols))
    return issues


def _to_raw(issue: _Issue, rel_path: str, root: Path) -> RawFinding:
    return RawFinding(
        rule_id=issue.rule_id,
        title=issue.title,
        category=CATEGORY,
        source=ScannerSource.SYMBOL_VERIFIER,
        severity=issue.severity,
        confidence=issue.confidence,
        description=issue.description,
        file_path=str((root / rel_path).resolve()),
        start_line=max(1, issue.line),
        end_line=max(1, issue.line),
        cwe_id=None,
        extra=issue.extra,
        pillar="verify",
    )


def verify_source(
    *, index: SymbolIndex, rel_path: str, source: str, root: Path | None = None
) -> list[RawFinding]:
    """Verify one file's imports and module-attribute usage against ``index``."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except (SyntaxError, ValueError, RecursionError):
        return []

    base_root = Path(root) if root is not None else index.root
    issues = _check_imports(tree, index, rel_path)
    issues.extend(_check_attributes(tree, _module_aliases(tree, index, _rel_dir(rel_path))))

    findings: list[RawFinding] = []
    seen: set[tuple[str, int]] = set()
    for issue in sorted(issues, key=lambda item: (item.line, item.rule_id)):
        key = (issue.rule_id, issue.line)
        if key in seen:
            continue
        seen.add(key)
        findings.append(_to_raw(issue, rel_path, base_root))
    return findings


def verify_repository(root: Path | str, *, index: SymbolIndex | None = None) -> VerificationReport:
    """Verify every Python file in ``root`` and return unified findings."""
    started = time.perf_counter()
    root = Path(root).resolve()
    project = discover(root)
    symbol_index = index if index is not None else SymbolIndex.build(root, declared=None)

    raw: list[RawFinding] = []
    verified = 0
    for path in project.python_files:
        rel = project.relative(path)
        try:
            source = read_source(path)
        except (OSError, ValueError):
            continue
        raw.extend(verify_source(index=symbol_index, rel_path=rel, source=source, root=root))
        verified += 1

    findings: list[UnifiedFinding] = normalize(raw, root, scan_id=None)
    return VerificationReport(
        root=str(root),
        files_verified=verified,
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
        findings=findings,
    )


__all__ = [
    "CATEGORY",
    "RULE_MISSING_ATTRIBUTE",
    "RULE_MISSING_SYMBOL",
    "RULE_UNKNOWN_MODULE",
    "verify_repository",
    "verify_source",
]
