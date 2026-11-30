"""Custom deterministic AST security rules.

Sources are parsed with :func:`ast.parse` and inspected. Nothing from the scanned
repository is ever imported, executed or evaluated.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from backend.analysis.base import AnalyzerStatus, RawFinding, ScanContext
from backend.analysis.secret_patterns import is_placeholder, looks_like_code
from backend.ingestion.discovery import DiscoveredProject, ensure_within_root
from backend.ingestion.parser import parse_file, safe_parse_source
from backend.schemas.contracts import Confidence, ScannerSource, Severity

SQL_EXEC_METHODS = {"execute", "executemany", "executescript"}
SHELL_SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
HASH_WEAK_ATTRS = {"md5", "sha1"}
SERIALIZERS_LOADS = {
    "pickle.loads",
    "pickle.load",
    "cPickle.loads",
    "cPickle.load",
    "marshal.loads",
    "marshal.load",
    "dill.loads",
    "dill.load",
}
YAML_UNSAFE_LOADERS = {"yaml.Loader", "yaml.UnsafeLoader", "yaml.FullLoader", "Loader", "UnsafeLoader", "FullLoader"}
INSECURE_TLS_FUNCS = {"get", "post", "put", "patch", "delete", "request", "head"}

SENSITIVE_NAME_RE = re.compile(
    r"(api[_-]?key|apikey|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key"
    r"|client[_-]?secret|auth[_-]?key|credential)",
    re.IGNORECASE,
)
SENSITIVE_CONTEXT_RE = re.compile(
    r"(token|secret|password|passwd|salt|nonce|session|csrf|otp|api[_-]?key|uuid)", re.IGNORECASE
)


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    cwe_id: str


RULES: dict[str, RuleSpec] = {
    "CG-SQLI": RuleSpec(
        "CG-SQLI", "SQL query built with string interpolation", "sql-injection", Severity.CRITICAL, Confidence.HIGH, "CWE-89"
    ),
    "CG-EXEC": RuleSpec(
        "CG-EXEC", "Dynamic code execution primitive", "code-execution", Severity.HIGH, Confidence.HIGH, "CWE-95"
    ),
    "CG-YAML": RuleSpec(
        "CG-YAML", "Unsafe YAML deserialization", "unsafe-deserialization", Severity.CRITICAL, Confidence.HIGH, "CWE-502"
    ),
    "CG-PICKLE": RuleSpec(
        "CG-PICKLE", "Unsafe object deserialization", "unsafe-deserialization", Severity.CRITICAL, Confidence.HIGH, "CWE-502"
    ),
    "CG-CMDI": RuleSpec(
        "CG-CMDI", "Shell command injection risk", "command-injection", Severity.CRITICAL, Confidence.HIGH, "CWE-78"
    ),
    "CG-OSCMD": RuleSpec(
        "CG-OSCMD", "OS command execution through a shell", "command-injection", Severity.CRITICAL, Confidence.HIGH, "CWE-78"
    ),
    "CG-WEAKHASH": RuleSpec(
        "CG-WEAKHASH", "Weak cryptographic hash algorithm", "weak-crypto", Severity.MEDIUM, Confidence.HIGH, "CWE-327"
    ),
    "CG-RANDOM": RuleSpec(
        "CG-RANDOM", "Insecure random generator in a security context", "insecure-random", Severity.MEDIUM, Confidence.MEDIUM, "CWE-330"
    ),
    "CG-SECRET": RuleSpec(
        "CG-SECRET", "Hardcoded credential in source", "hardcoded-secret", Severity.HIGH, Confidence.HIGH, "CWE-798"
    ),
    "CG-TLS": RuleSpec(
        "CG-TLS", "TLS certificate verification disabled", "insecure-transport", Severity.MEDIUM, Confidence.HIGH, "CWE-295"
    ),
}


def _dotted_name(node: ast.AST) -> str:
    """Best-effort dotted name for a Name/Attribute chain, e.g. ``hashlib.md5``."""
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    elif isinstance(current, ast.Call):  # e.g. obj().method
        return ""
    return ".".join(reversed(parts))


def _tail(node: ast.AST) -> str:
    name = _dotted_name(node)
    return name.rsplit(".", 1)[-1] if name else ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _dynamic_sql_reason(node: ast.AST) -> str | None:
    """Return why a query argument is dynamically built, or None if it is safe."""
    if isinstance(node, ast.JoinedStr):
        if any(isinstance(part, ast.FormattedValue) for part in node.values):
            return "f-string interpolation"
        return None
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod):
            if isinstance(node.left, ast.Constant) or isinstance(node.left, ast.JoinedStr):
                return "%-formatting"
        if isinstance(node.op, ast.Add):
            if isinstance(node.left, (ast.Constant, ast.JoinedStr, ast.BinOp)) or isinstance(
                node.right, (ast.Name, ast.Attribute, ast.Call)
            ):
                return "string concatenation"
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return ".format() interpolation"
    return None


def _target_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return _target_name(node.value)
    return None


class _SecurityVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[RawFinding] = []
        self._function_stack: list[str] = []
        self._sensitive_ranges: list[tuple[int, int]] = []

    # -- helpers -----------------------------------------------------------
    def _emit(
        self,
        spec: RuleSpec,
        node: ast.AST,
        description: str,
        *,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        extra: dict | None = None,
    ) -> None:
        start = int(getattr(node, "lineno", 1) or 1)
        end = int(getattr(node, "end_lineno", start) or start)
        self.findings.append(
            RawFinding(
                rule_id=spec.rule_id,
                title=spec.title,
                category=spec.category,
                source=ScannerSource.CUSTOM_AST,
                severity=severity or spec.severity,
                confidence=confidence or spec.confidence,
                description=description,
                file_path=self.rel_path,
                start_line=start,
                end_line=end,
                cwe_id=spec.cwe_id,
                extra=extra or {},
            )
        )

    def _in_sensitive_context(self, node: ast.AST) -> bool:
        line = int(getattr(node, "lineno", 0) or 0)
        for start, end in self._sensitive_ranges:
            if start <= line <= end:
                return True
        return any(SENSITIVE_CONTEXT_RE.search(name or "") for name in self._function_stack)

    # -- traversal ---------------------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._function_stack.append(node.name)
        self.generic_visit(node)
        self._function_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        for target in node.targets:
            name = _target_name(target)
            if name and SENSITIVE_NAME_RE.search(name):
                self._sensitive_ranges.append(
                    (node.lineno, int(getattr(node, "end_lineno", node.lineno) or node.lineno))
                )
            value = node.value
            if name and SENSITIVE_NAME_RE.search(name):
                literal = _const_str(value)
                if literal is not None and len(literal) >= 8 and not is_placeholder(literal) and not looks_like_code(literal):
                    strong = bool(
                        re.match(r"^(AKIA|ASIA|gh[pousr]_|xox[baprs]-|-----BEGIN)", literal)
                    )
                    self._emit(
                        RULES["CG-SECRET"],
                        node,
                        f"Variable '{name}' is assigned a literal credential. Secrets committed to source "
                        "end up in git history, CI logs and backups, and cannot be rotated per environment.",
                        severity=Severity.CRITICAL if strong else Severity.HIGH,
                    )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:  # noqa: N802
        name = _target_name(node.target)
        literal = _const_str(node.value)
        if name and SENSITIVE_NAME_RE.search(name) and literal and len(literal) >= 8:
            if not is_placeholder(literal) and not looks_like_code(literal):
                self._emit(
                    RULES["CG-SECRET"],
                    node,
                    f"Annotated variable '{name}' is assigned a literal credential that is committed to source.",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        name = _dotted_name(node.func)
        tail = name.rsplit(".", 1)[-1] if name else ""

        # 1. SQL injection -------------------------------------------------
        if tail in SQL_EXEC_METHODS and node.args:
            reason = _dynamic_sql_reason(node.args[0])
            if reason:
                self._emit(
                    RULES["CG-SQLI"],
                    node,
                    f"Query passed to '{name or tail}()' is assembled with {reason}, so attacker-controlled "
                    "input becomes part of the SQL text instead of being bound as a parameter.",
                )

        # 2. Dynamic code execution ---------------------------------------
        if tail in {"eval", "exec", "compile"} and isinstance(node.func, (ast.Name, ast.Attribute)):
            if name in {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile"}:
                literal = _const_str(node.args[0]) if node.args else None
                confidence = Confidence.LOW if literal is not None else Confidence.HIGH
                self._emit(
                    RULES["CG-EXEC"],
                    node,
                    f"'{tail}()' runs code built at runtime. If any part of the input is attacker influenced, "
                    "this is arbitrary code execution inside your process.",
                    confidence=confidence,
                )

        # 3. Unsafe deserialization ---------------------------------------
        if name in SERIALIZERS_LOADS and node.args:
            self._emit(
                RULES["CG-PICKLE"],
                node,
                f"'{name}()' reconstructs arbitrary Python objects, and object graphs can execute code on "
                "load. Untrusted payloads therefore equal remote code execution.",
            )
        elif name == "yaml.load":
            loader = _kwarg(node, "Loader")
            loader_name = _dotted_name(loader) if loader is not None else ""
            if loader is None or loader_name in YAML_UNSAFE_LOADERS or _const_str(loader) in {"unsafe", "full"}:
                self._emit(
                    RULES["CG-YAML"],
                    node,
                    "yaml.load() without a safe loader can construct arbitrary Python objects through YAML tags "
                    "such as !!python/object/apply, which executes code during parsing.",
                )

        # 4. Command injection --------------------------------------------
        if tail in SHELL_SUBPROCESS_FUNCS and name.startswith(("subprocess.", "asyncio.")):
            shell_kw = _kwarg(node, "shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                self._emit(
                    RULES["CG-CMDI"],
                    node,
                    f"'{name}()' is invoked with shell=True, so the command string is handed to the system "
                    "shell where metacharacters (; | && $()) are interpreted.",
                )
        if name in {"os.system", "os.popen", "os.spawnl", "os.spawnv", "commands.getoutput"}:
            self._emit(
                RULES["CG-OSCMD"],
                node,
                f"'{name}()' always runs through the system shell, so any interpolated value can append or "
                "replace the command.",
            )
        if tail == "run" and name.startswith("os.") and isinstance(_kwarg(node, "shell"), ast.Constant):
            if _kwarg(node, "shell").value is True:  # type: ignore[union-attr]
                self._emit(RULES["CG-OSCMD"], node, f"'{name}()' runs with shell=True.")

        # 5. Weak cryptography -------------------------------------------
        if name in {"hashlib.md5", "hashlib.sha1"} or (
            name == "hashlib.new" and node.args and (_const_str(node.args[0]) or "").lower() in HASH_WEAK_ATTRS
        ):
            algorithm = _const_str(node.args[0]).lower() if name == "hashlib.new" and node.args else tail
            self._emit(
                RULES["CG-WEAKHASH"],
                node,
                f"'{algorithm}' is collision-broken and far too fast for password or integrity use; use "
                "hashlib.sha256 for integrity and a salted KDF (bcrypt/argon2/scrypt) for passwords.",
            )

        # 6. Insecure randomness -----------------------------------------
        if name.startswith(("random.", "numpy.random.", "np.random.")) and tail not in {
            "seed",
            "getstate",
            "setstate",
        }:
            if self._in_sensitive_context(node):
                self._emit(
                    RULES["CG-RANDOM"],
                    node,
                    f"'{name}()' is a Mersenne-Twister PRNG whose state can be predicted from a few outputs; it "
                    "must never produce tokens, passwords, salts or session identifiers.",
                )

        # 7. TLS verification disabled ------------------------------------
        if tail in INSECURE_TLS_FUNCS and name.startswith(("requests.", "httpx.", "session.")):
            verify = _kwarg(node, "verify")
            if isinstance(verify, ast.Constant) and verify.value is False:
                self._emit(
                    RULES["CG-TLS"],
                    node,
                    f"'{name}(verify=False)' accepts any certificate, so the TLS connection provides no "
                    "authentication and is trivially interceptable.",
                )

        self.generic_visit(node)


def analyze_source(rel_path: str, source: str) -> list[RawFinding]:
    """Run all custom rules against in-memory source (no filesystem access)."""
    tree, error = safe_parse_source(source, filename=rel_path)
    if tree is None or error:
        return []
    visitor = _SecurityVisitor(rel_path, source.splitlines())
    visitor.visit(tree)
    unique: dict[tuple[int, str], RawFinding] = {}
    for finding in visitor.findings:
        unique.setdefault((finding.start_line, finding.category), finding)
    return sorted(unique.values(), key=lambda f: (f.start_line, f.rule_id))


def analyze_file(path: Path, rel_path: str) -> list[RawFinding]:
    module = parse_file(path, rel_path)
    if not module.ok:
        return []
    return analyze_source(rel_path, module.source)


class CustomAstAnalyzer:
    name = "custom-ast"
    source = ScannerSource.CUSTOM_AST

    def available(self) -> AnalyzerStatus:
        return AnalyzerStatus(name=self.name, available=True, detail="built-in ast rules")

    def scan(self, project: DiscoveredProject, ctx: ScanContext) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in project.python_files:
            try:
                safe_path = ensure_within_root(project.root, path)
            except ValueError:
                continue
            rel = project.relative(safe_path)
            findings.extend(analyze_file(safe_path, rel))
        return findings
