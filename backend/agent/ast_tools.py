"""Deterministic AST evidence tools for the agent.

Everything here is read-only static analysis: sources are parsed with
``ast.parse`` and never imported, executed or evaluated. The tools answer the two
questions an autonomous remediation agent must be able to justify:

* where did this value come from (``trace_variable_origin``)
* how does attacker-reachable code get here (``find_find_callers``)
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from backend.ingestion.discovery import discover, ensure_within_root
from backend.ingestion.parser import read_source

MAX_FILES = 400
MAX_DEPTH = 4
MAX_CHAIN = 5

# Values that enter the process from outside the trust boundary.
EXTERNAL_ROOTS = frozenset(
    {
        "request",
        "requests",
        "flask",
        "payload",
        "event",
        "body",
        "params",
        "query",
        "argv",
        "environ",
        "input",
        "webhook",
        "json",
        "form",
        "args",
    }
)
EXTERNAL_ATTRS = frozenset(
    {
        "args",
        "form",
        "json",
        "values",
        "get_json",
        "get_data",
        "data",
        "body",
        "POST",
        "GET",
        "argv",
        "environ",
        "getlist",
        "query_params",
        "path_params",
    }
)
EXTERNAL_CALLS = frozenset(
    {"input", "os.getenv", "os.environ.get", "sys.argv", "getenv", "read", "recv", "decode"}
)

SINK_TAILS = frozenset(
    {
        "run",
        "call",
        "check_output",
        "check_call",
        "Popen",
        "system",
        "popen",
        "execute",
        "executemany",
        "eval",
        "exec",
        "compile",
        "load",
        "loads",
        "safe_load",
        "md5",
        "sha1",
    }
)

ENTRYPOINT_HINTS = ("webhook", "handle", "route", "endpoint", "view", "handler", "api", "main")

# A parameter whose name looks like request payload should be treated as tainted:
# entrypoints routinely forward their raw body through several helpers.
EXTERNAL_NAME_PREFIXES = (
    "request",
    "payload",
    "body",
    "event",
    "params",
    "query",
    "webhook",
    "raw_",
    "input",
    "form",
    "data",
)


def _looks_external(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.startswith(prefix) for prefix in EXTERNAL_NAME_PREFIXES)


@dataclass
class Origin:
    kind: str  # external_input | hardcoded_literal | function_parameter | derived | unknown
    sources: list[str] = field(default_factory=list)
    chain: list[str] = field(default_factory=list)


def _tail(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def dotted_name(node: ast.AST) -> str:
    """Best-effort dotted name for a call target / attribute chain."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return dotted_name(node.value)
    return ""


def _parse(root: Path, rel_path: str) -> tuple[ast.Module, str]:
    path = ensure_within_root(root, rel_path)
    source = read_source(path)
    return ast.parse(source), source


def _function_of(tree: ast.Module, line: int) -> ast.AST | None:
    """Innermost function (or module) whose body contains ``line``."""
    best: ast.AST | None = tree
    best_span = (0, 10**9)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            if start <= line <= end:
                span = end - start
                if span <= best_span[1] - best_span[0]:
                    best = node
                    best_span = (start, end)
    return best


def _parameters(func: ast.AST) -> list[str]:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    args = func.args
    return [a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]]


def _assignment_for(scope: ast.AST, name: str, before_line: int) -> ast.AST | None:
    """Nearest preceding assignment to ``name`` inside ``scope``."""
    found: ast.AST | None = None
    for node in ast.walk(scope):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            line = node.lineno
            if line >= before_line:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name) and target.id == name:
                    if found is None or line > getattr(found, "lineno", 0):
                        found = node
    return found


def _classify(node: ast.AST, scope: ast.AST, source: str, depth: int = 0) -> Origin:
    """Classify where the value of ``node`` comes from."""
    if depth > MAX_DEPTH:
        return Origin("unknown")

    if isinstance(node, ast.Constant):
        return Origin("hardcoded_literal", chain=[f"literal: {ast.unparse(node)[:60]}"])

    if isinstance(node, ast.JoinedStr):
        parts = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        origins = [_classify(part, scope, source, depth + 1) for part in parts]
        return _merge(origins, "derived", "f-string")

    if isinstance(node, ast.BinOp):
        left = _classify(node.left, scope, source, depth + 1)
        right = _classify(node.right, scope, source, depth + 1)
        return _merge([left, right], "derived", "concatenation/format")

    if isinstance(node, ast.Call):
        name = dotted_name(node.func)
        tail = _tail(node.func)
        root = name.split(".")[0]
        if name in EXTERNAL_CALLS or tail in EXTERNAL_CALLS or root in EXTERNAL_ROOTS:
            return Origin("external_input", sources=[f"{name}()"], chain=[f"call {name}()"])
        if tail in {"get", "getlist"} and isinstance(node.func, ast.Attribute):
            inner = _classify(node.func.value, scope, source, depth + 1)
            if inner.kind in {"external_input", "function_parameter"}:
                return Origin(
                    "external_input",
                    sources=sorted(set(inner.sources + [f"{name}()"])),
                    chain=inner.chain + [f"call {name}()"],
                )
        merged = _merge([_classify(a, scope, source, depth + 1) for a in node.args], "derived", f"call {name}()")
        return merged

    if isinstance(node, ast.Attribute):
        name = dotted_name(node)
        root = name.split(".")[0]
        if root in EXTERNAL_ROOTS or _looks_external(root) or _tail(node) in EXTERNAL_ATTRS:
            return Origin("external_input", sources=[name], chain=[f"attribute {name}"])
        return Origin("unknown", chain=[f"attribute {name}"])

    if isinstance(node, ast.Subscript):
        name = dotted_name(node.value)
        if name.split(".")[0] in EXTERNAL_ROOTS:
            return Origin("external_input", sources=[name], chain=[f"subscript {name}[...]"])
        return _classify(node.slice, scope, source, depth + 1)

    if isinstance(node, ast.Name):
        if node.id in _parameters(scope):
            if _looks_external(node.id):
                return Origin(
                    "external_input",
                    sources=[f"parameter {node.id}"],
                    chain=[f"parameter {node.id} (request payload)"],
                )
            return Origin("function_parameter", chain=[f"parameter {node.id}"])
        assignment = _assignment_for(scope, node.id, getattr(node, "lineno", 10**9))
        if assignment is not None:
            value = assignment.value if isinstance(assignment, (ast.Assign, ast.AnnAssign)) else None
            if value is not None:
                inner = _classify(value, scope, source, depth + 1)
                return Origin(inner.kind, inner.sources, [f"{node.id} <- {ast.unparse(value)[:60]}", *inner.chain])
        return Origin("unknown", chain=[f"name {node.id}"])

    if isinstance(node, ast.IfExp):
        return _merge(
            [
                _classify(node.body, scope, source, depth + 1),
                _classify(node.orelse, scope, source, depth + 1),
            ],
            "derived",
            "conditional",
        )

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return _merge([_classify(e, scope, source, depth + 1) for e in node.elts], "derived", "collection")

    if isinstance(node, ast.Dict):
        return _merge([_classify(v, scope, source, depth + 1) for v in node.values if v is not None], "derived", "dict")

    return Origin("unknown")


def _merge(origins: list[Origin], fallback: str, label: str) -> Origin:
    sources: list[str] = []
    chain: list[str] = []
    for origin in origins:
        sources.extend(origin.sources)
        chain.extend(origin.chain)
    if any(o.kind == "external_input" for o in origins):
        return Origin("external_input", sorted(set(sources)), chain)
    if origins and all(o.kind == "hardcoded_literal" for o in origins):
        return Origin("hardcoded_literal", sources, [label, *chain])
    if any(o.kind == "function_parameter" for o in origins):
        return Origin("function_parameter", sorted(set(sources)), chain)
    if any(o.kind == "unknown" for o in origins):
        return Origin("unknown", sorted(set(sources)), chain)
    return Origin(fallback, sorted(set(sources)), chain)


def _call_sites(root: Path, function_name: str) -> list[dict]:
    """Every direct call to ``function_name`` in the repository (bounded)."""
    sites: list[dict] = []
    project = discover(root)
    for path in project.python_files[:MAX_FILES]:
        rel = path.relative_to(project.root).as_posix()
        try:
            source = read_source(path)
            tree = ast.parse(source)
        except (OSError, SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if _tail(node.func) != function_name:
                continue
            caller = _function_of(tree, node.lineno)
            caller_name = getattr(caller, "name", "<module>")
            sites.append(
                {
                    "caller": caller_name,
                    "file": rel,
                    "line": node.lineno,
                    "args": [ast.unparse(a)[:80] for a in node.args],
                    "_node": node,
                    "_scope": caller,
                    "tree": tree,
                }
            )
    return sites


def _enclosing_name(node: ast.AST | None) -> str:
    return getattr(node, "name", "<module>") if node is not None else "<module>"


def trace_variable_origin(root: Path, rel_path: str, line: int, variable: str) -> dict:
    """Trace ``variable`` at ``line`` back to its origin, following one caller hop."""
    tree, source = _parse(root, rel_path)
    scope = _function_of(tree, line)
    result: dict = {
        "variable": variable,
        "file": rel_path,
        "line": line,
        "function": _enclosing_name(scope),
        "origin": "unknown",
        "sources": [],
        "chain": [],
        "callers": [],
        "externally_reachable": False,
    }

    parameter_names = _parameters(scope) if scope is not None else []
    if variable in parameter_names:
        index = parameter_names.index(variable)
        origin = Origin("function_parameter", chain=[f"parameter {variable} of {_enclosing_name(scope)}"])
    else:
        index = -1
        assignment = _assignment_for(scope, variable, line) if scope is not None else None
        if assignment is None:
            result["chain"] = [f"no assignment found for {variable} before line {line}"]
            return result
        value = assignment.value if isinstance(assignment, (ast.Assign, ast.AnnAssign)) else None
        origin = _classify(value, scope, source) if value is not None else Origin("unknown")

    result["origin"] = origin.kind
    result["sources"] = origin.sources
    result["chain"] = origin.chain

    if origin.kind == "function_parameter":
        callers: list[dict] = []
        for site in _call_sites(root, _enclosing_name(scope)):
            argument = site["args"][index] if index < len(site["args"]) else None
            caller_origin = Origin("unknown")
            if argument is not None and index < len(site["_node"].args):
                caller_origin = _classify(site["_node"].args[index], site["_scope"], "")
            callers.append(
                {
                    "caller": site["caller"],
                    "file": site["file"],
                    "line": site["line"],
                    "argument": argument,
                    "argument_origin": caller_origin.kind,
                    "sources": caller_origin.sources,
                }
            )
        result["callers"] = callers
        result["externally_reachable"] = any(c["argument_origin"] == "external_input" for c in callers)

    result["externally_reachable"] = bool(
        result["externally_reachable"] or origin.kind == "external_input"
    )
    return result


def _is_entrypoint(func: ast.AST | None) -> bool:
    if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for decorator in func.decorator_list:
        name = dotted_name(decorator).lower()
        if any(marker in name for marker in ("route", "get", "post", "put", "delete", "patch", "task")):
            return True
    return False


def find_callers(root: Path, rel_path: str, function_name: str, line: int | None = None) -> dict:
    """Map callers of ``function_name`` upward toward an entrypoint."""
    tree, _source = _parse(root, rel_path)
    target = function_name
    if not target and line is not None:
        target = _enclosing_name(_function_of(tree, line))

    callers: list[dict] = []
    chain: list[str] = [target]
    entrypoints: list[str] = []
    seen: set[str] = {target}
    frontier = [target]

    for _depth in range(MAX_CHAIN):
        next_frontier: list[str] = []
        for name in frontier:
            for site in _call_sites(root, name):
                record = {
                    "caller": site["caller"],
                    "file": site["file"],
                    "line": site["line"],
                    "args": site["args"],
                }
                if record not in callers:
                    callers.append(record)
                if site["caller"] not in chain:
                    chain.append(site["caller"])
                caller_def = _function_of(site["tree"], site["line"])
                if _is_entrypoint(caller_def) or any(
                    hint in site["caller"].lower() for hint in ENTRYPOINT_HINTS
                ):
                    if site["caller"] not in entrypoints:
                        entrypoints.append(site["caller"])
                if site["caller"] not in seen:
                    seen.add(site["caller"])
                    next_frontier.append(site["caller"])
        if not next_frontier:
            break
        frontier = next_frontier

    return {
        "function": target,
        "file": rel_path,
        "callers": callers[:20],
        "chain": list(reversed(chain)) if entrypoints else chain,
        "entrypoints": entrypoints,
        "reachable_from_entrypoint": bool(entrypoints),
    }


def sink_call_at(root: Path, rel_path: str, line: int) -> dict:
    """Describe the security sink call on ``line`` (argument names, shell flag)."""
    tree, _source = _parse(root, rel_path)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or node.lineno != line:
            continue
        tail = _tail(node.func)
        if tail not in SINK_TAILS:
            continue
        first = node.args[0] if node.args else None
        names: list[str] = []
        if isinstance(first, ast.Name):
            names = [first.id]
        elif first is not None:
            # An f-string or a concatenation hides the tainted name one level down:
            # `f"... {username}"` and `"ping " + host` both reference a real value.
            for inner in ast.walk(first):
                if isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Load):
                    if inner.id not in names:
                        names.append(inner.id)
        return {
            "call": dotted_name(node.func),
            "line": line,
            "argument": ast.unparse(first)[:120] if first is not None else None,
            "argument_name": names[0] if names else None,
            "argument_names": names[:6],
            "shell_true": any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ),
        }
    return {
        "call": None,
        "line": line,
        "argument": None,
        "argument_name": None,
        "argument_names": [],
        "shell_true": False,
    }
