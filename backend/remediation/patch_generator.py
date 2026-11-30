"""Deterministic, formatting-preserving patch proposals.

LibCST is used so untouched code keeps its exact formatting and comments. A patch
is only ever a *proposal*: nothing here writes to the user's repository.
"""

from __future__ import annotations

import ast
import difflib
import re
from dataclasses import dataclass

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
WEAK_HASHES = {"md5": "sha256", "sha1": "sha256"}
HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

RULES_WITH_PATCH: dict[str, str] = {
    "CG-YAML": "yaml-load-to-safe-load",
    "B506": "yaml-load-to-safe-load",
    "CG-WEAKHASH": "weak-hash-to-sha256",
    "B303": "weak-hash-to-sha256",
    "B324": "weak-hash-to-sha256",
    "CG-CMDI": "shell-true-to-false",
    "B602": "shell-true-to-false",
    "CG-SECRET": "literal-secret-to-env",
    "B105": "literal-secret-to-env",
    "B107": "literal-secret-to-env",
    "CG-SQLI": "sql-fstring-to-parameters",
    "B608": "sql-fstring-to-parameters",
}

NO_PATCH_REASONS: dict[str, str] = {
    "CG-EXEC": "eval/exec has no semantics-preserving automatic replacement; fix by removing the dynamic call.",
    "B307": "eval() has no safe automatic rewrite; replace it with explicit logic.",
    "B102": "exec() has no safe automatic rewrite; replace it with explicit logic.",
    "CG-PICKLE": "pickle payloads are opaque; migrating the format must be done by a human.",
    "B301": "pickle payloads are opaque; migrating the format must be done by a human.",
    "CG-OSCMD": "os.system has no argument-splitting equivalent that preserves shell semantics.",
    "CG-RANDOM": "token generation needs a deliberate secrets.* rewrite per call site.",
    "CG-TLS": "certificate trust must be repaired in the environment, not by editing the call.",
}


class PatchGenerationError(RuntimeError):
    """Raised when a deterministic rewrite cannot be produced safely."""


class PatchApplyError(RuntimeError):
    """Raised when a unified diff does not apply to the current file content."""


@dataclass
class GeneratedPatch:
    rule_id: str
    strategy: str
    description: str
    original_source: str
    patched_source: str
    unified_diff: str
    requires_review: bool = False


# ---------------------------------------------------------------------------
# Unified diff helpers
# ---------------------------------------------------------------------------
def make_unified_diff(original: str, patched: str, rel_path: str, context: int = 3) -> str:
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        n=context,
    )
    return "".join(diff)


def _split_keepends(text: str) -> list[str]:
    return text.splitlines(keepends=True)


def apply_unified_diff(original: str, diff_text: str) -> str:
    """Apply a unified diff produced by :func:`make_unified_diff`.

    Implemented in-process (no ``patch`` binary, no shell) and strict: every
    context/removal line must match exactly, otherwise the patch is rejected.
    """
    if not diff_text.strip():
        raise PatchApplyError("empty diff")

    original_lines = _split_keepends(original)
    hunks: list[tuple[int, int, list[tuple[str, str]]]] = []
    current: tuple[int, int, list[tuple[str, str]]] | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("--- ") or raw_line.startswith("+++ "):
            continue
        if raw_line.startswith("@@"):
            match = HUNK_HEADER_RE.match(raw_line)
            if not match:
                raise PatchApplyError(f"malformed hunk header: {raw_line}")
            old_start = int(match.group(1))
            old_len = int(match.group(2)) if match.group(2) is not None else 1
            if current is not None:
                hunks.append(current)
            current = (old_start, old_len, [])
            continue
        if raw_line.startswith("\\ No newline"):
            continue
        if current is None:
            continue
        if raw_line.startswith("+"):
            current[2].append(("+", raw_line[1:]))
        elif raw_line.startswith("-"):
            current[2].append(("-", raw_line[1:]))
        elif raw_line.startswith(" ") or raw_line == "":
            current[2].append((" ", raw_line[1:]))
        else:
            raise PatchApplyError(f"unexpected diff line: {raw_line!r}")
    if current is not None:
        hunks.append(current)
    if not hunks:
        raise PatchApplyError("diff contains no hunks")

    result: list[str] = []
    cursor = 0
    for old_start, old_len, lines in hunks:
        target_index = old_start - 1 if old_len > 0 else old_start
        if target_index < cursor or target_index > len(original_lines):
            raise PatchApplyError("hunk position is out of range")
        result.extend(original_lines[cursor:target_index])
        cursor = target_index
        for tag, text in lines:
            if tag in (" ", "-"):
                if cursor >= len(original_lines):
                    raise PatchApplyError("hunk runs past end of file")
                actual = original_lines[cursor]
                if actual.rstrip("\r\n") != text.rstrip("\r\n"):
                    raise PatchApplyError(
                        f"context mismatch at line {cursor + 1}: expected {text!r}, found {actual!r}"
                    )
                if tag == " ":
                    result.append(actual)
                cursor += 1
            else:
                result.append(text if text.endswith(("\n", "\r")) else text + "\n")
    result.extend(original_lines[cursor:])
    return "".join(result)


# ---------------------------------------------------------------------------
# LibCST transformers
# ---------------------------------------------------------------------------
def _keyword_arg(call: cst.Call, name: str) -> cst.Arg | None:
    """LibCST stores keyword arguments as ``Arg(keyword=Name(...))``."""
    for argument in call.args:
        if argument.keyword is not None and argument.keyword.value == name:
            return argument
    return None


def _drop_keyword(call: cst.Call, name: str) -> tuple[cst.Arg, ...]:
    kept = [arg for arg in call.args if not (arg.keyword is not None and arg.keyword.value == name)]
    if kept and len(kept) != len(call.args):
        last = kept[-1]
        if last.comma is not cst.MaybeSentinel.DEFAULT:
            kept[-1] = last.with_changes(comma=cst.MaybeSentinel.DEFAULT)
    return tuple(kept)


class _BaseTransformer(cst.CSTTransformer):
    def __init__(self, positions, target_line: int) -> None:
        self.positions = positions
        self.target_line = target_line
        self.changed = False

    def _line(self, node: cst.CSTNode) -> int:
        position = self.positions.get(node)
        return position.start.line if position is not None else -1

    def _matches(self, node: cst.CSTNode) -> bool:
        return self._line(node) == self.target_line


class _YamlLoadTransformer(_BaseTransformer):
    """``yaml.load(x)`` -> ``yaml.safe_load(x)`` (drops an explicit unsafe Loader)."""

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:  # noqa: N802
        func = updated_node.func
        if not isinstance(func, cst.Attribute) or func.attr.value != "load":
            return updated_node
        if not isinstance(func.value, cst.Name) or func.value.value != "yaml":
            return updated_node
        if not self._matches(original_node):
            return updated_node
        safe_attr = func.with_changes(attr=cst.Name("safe_load"))
        self.changed = True
        return updated_node.with_changes(func=safe_attr, args=_drop_keyword(updated_node, "Loader"))


class _HashTransformer(_BaseTransformer):
    """``hashlib.md5/sha1`` -> ``hashlib.sha256``; ``hashlib.new('md5')`` -> ``'sha256'``."""

    def leave_Attribute(self, original_node: cst.Attribute, updated_node: cst.Attribute) -> cst.Attribute:  # noqa: N802
        if (
            updated_node.attr.value in WEAK_HASHES
            and isinstance(updated_node.value, cst.Name)
            and updated_node.value.value == "hashlib"
            and self._matches(original_node)
        ):
            self.changed = True
            return updated_node.with_changes(attr=cst.Name(WEAK_HASHES[updated_node.attr.value]))
        return updated_node

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:  # noqa: N802
        func = updated_node.func
        if (
            isinstance(func, cst.Attribute)
            and func.attr.value == "new"
            and isinstance(func.value, cst.Name)
            and func.value.value == "hashlib"
            and updated_node.args
            and self._matches(original_node)
        ):
            first = updated_node.args[0].value
            if isinstance(first, cst.SimpleString):
                literal = first.evaluated_value
                if isinstance(literal, str) and literal.lower() in WEAK_HASHES:
                    self.changed = True
                    quote = first.value[0] if first.value[:1] in {"'", '"'} else '"'
                    replacement = WEAK_HASHES[literal.lower()]
                    new_arg = updated_node.args[0].with_changes(
                        value=cst.SimpleString(f"{quote}{replacement}{quote}")
                    )
                    return updated_node.with_changes(args=(new_arg, *updated_node.args[1:]))
        return updated_node


class _ShellTransformer(_BaseTransformer):
    """``subprocess.*(..., shell=True)`` -> ``shell=False``."""

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:  # noqa: N802
        func = updated_node.func
        if not isinstance(func, cst.Attribute) or func.attr.value not in SUBPROCESS_FUNCS:
            return updated_node
        if not isinstance(func.value, cst.Name) or func.value.value != "subprocess":
            return updated_node
        if not self._matches(original_node):
            return updated_node
        shell_arg = _keyword_arg(updated_node, "shell")
        if shell_arg is None or not (isinstance(shell_arg.value, cst.Name) and shell_arg.value.value == "True"):
            return updated_node
        new_args = []
        for argument in updated_node.args:
            if argument is shell_arg:
                argument = argument.with_changes(value=cst.Name("False"))
            new_args.append(argument)
        self.changed = True
        return updated_node.with_changes(args=tuple(new_args))


class _SecretToEnvTransformer(_BaseTransformer):
    """``API_KEY = 'literal'`` -> ``API_KEY = os.environ.get('API_KEY')``."""

    def leave_Assign(self, original_node: cst.Assign, updated_node: cst.Assign) -> cst.Assign:  # noqa: N802
        if not self._matches(original_node) or not isinstance(updated_node.value, cst.SimpleString):
            return updated_node
        if len(updated_node.targets) != 1:
            return updated_node
        target = updated_node.targets[0].target
        if not isinstance(target, cst.Name):
            return updated_node
        name = target.value
        self.changed = True
        return updated_node.with_changes(
            value=cst.parse_expression(f"os.environ.get({name!r})"),
        )


class _SqlParameterTransformer(_BaseTransformer):
    """``cursor.execute(f"... {x}")`` -> ``cursor.execute("... ?", (x,))``."""

    EXEC_METHODS = {"execute", "executemany", "executescript"}

    def leave_Call(self, original_node: cst.Call, updated_node: cst.Call) -> cst.Call:  # noqa: N802
        func = updated_node.func
        if not isinstance(func, cst.Attribute) or func.attr.value not in self.EXEC_METHODS:
            return updated_node
        if not updated_node.args or not self._matches(original_node):
            return updated_node

        query_arg = updated_node.args[0]
        parsed = self._parse_dynamic_query(query_arg.value)
        if parsed is None:
            return updated_node
        sql, params = parsed
        if not params:
            return updated_node

        new_args = [query_arg.with_changes(value=cst.SimpleString(repr(sql)))]
        if params:
            new_args.append(cst.Arg(cst.Tuple([cst.Element(param) for param in params])))
        self.changed = True
        return updated_node.with_changes(args=tuple(new_args))

    def _parse_dynamic_query(self, node: cst.BaseExpression):
        if isinstance(node, cst.FormattedString):
            return self._parse_joined_str(node)
        if (
            isinstance(node, cst.BinaryOperation)
            and isinstance(node.operator, cst.Modulo)
            and isinstance(node.left, cst.SimpleString)
        ):
            template = node.left.evaluated_value
            if not isinstance(template, str) or "%(" in template:
                return None
            placeholders = template.count("%s")
            if placeholders == 0:
                return None
            right = node.right
            if isinstance(right, cst.Tuple):
                params = [element.value for element in right.elements]
            else:
                params = [right]
            if len(params) != placeholders:
                return None
            return template.replace("%s", "?"), params
        return None

    def _parse_joined_str(self, node: cst.FormattedString):
        sql_parts: list[str] = []
        params: list[cst.BaseExpression] = []
        pending_quote: str | None = None

        for part in node.parts:
            if isinstance(part, cst.FormattedStringText):
                text = part.value
                if pending_quote and text.startswith(pending_quote):
                    text = text[len(pending_quote) :]
                    pending_quote = None
                sql_parts.append(text)
            elif isinstance(part, cst.FormattedStringExpression):
                if part.conversion is not None or part.format_spec is not None:
                    return None  # formatting cannot be represented as a bound parameter
                params.append(part.expression)
                if sql_parts:
                    tail = sql_parts[-1].rstrip()
                    if tail.endswith(("'", '"')):
                        pending_quote = tail[-1]
                        sql_parts[-1] = tail[:-1]
                sql_parts.append("?")
            else:
                return None

        if not params:
            return None
        return "".join(sql_parts), params


class _AddOsImport(cst.CSTTransformer):
    def __init__(self) -> None:
        self.changed = False

    def leave_Module(self, original_node: cst.Module, updated_node: cst.Module) -> cst.Module:  # noqa: N802
        for statement in updated_node.body:
            node = statement
            if isinstance(node, cst.SimpleStatementLine) and node.body:
                first = node.body[0]
                if isinstance(first, cst.Import):
                    for alias in first.names:
                        if isinstance(alias.name, cst.Name) and alias.name.value == "os":
                            return updated_node
                if isinstance(first, cst.ImportFrom) and first.module is not None:
                    if isinstance(first.module, cst.Name) and first.module.value == "os":
                        return updated_node

        insert_at = 0
        for index, statement in enumerate(updated_node.body):
            is_docstring = (
                isinstance(statement, cst.SimpleStatementLine)
                and bool(statement.body)
                and isinstance(statement.body[0], cst.Expr)
                and isinstance(statement.body[0].value, cst.SimpleString)
            )
            is_future = (
                isinstance(statement, cst.SimpleStatementLine)
                and bool(statement.body)
                and isinstance(statement.body[0], cst.ImportFrom)
                and isinstance(statement.body[0].module, cst.Name)
                and statement.body[0].module.value == "__future__"
            )
            if is_docstring or is_future:
                insert_at = index + 1
                continue
            break

        import_line = cst.SimpleStatementLine(
            body=[cst.Import(names=[cst.ImportAlias(name=cst.Name("os"))])],
            leading_lines=[],
        )
        body = list(updated_node.body)
        body.insert(insert_at, import_line)
        if insert_at < len(updated_node.body):
            body.insert(insert_at + 1, cst.EmptyLine())
        self.changed = True
        return updated_node.with_changes(body=tuple(body))


STRATEGIES = {
    "yaml-load-to-safe-load": (_YamlLoadTransformer, False, "yaml.load -> yaml.safe_load"),
    "weak-hash-to-sha256": (_HashTransformer, False, "hashlib md5/sha1 -> sha256"),
    "shell-true-to-false": (_ShellTransformer, True, "subprocess shell=True -> shell=False"),
    "literal-secret-to-env": (_SecretToEnvTransformer, True, "literal credential -> os.environ.get()"),
    "sql-fstring-to-parameters": (_SqlParameterTransformer, True, "interpolated SQL -> bound parameters"),
}


def _transform(source: str, transformer_cls, target_line: int, strategy: str) -> tuple[str, bool]:
    module = cst.parse_module(source)
    wrapper = MetadataWrapper(module)
    positions = wrapper.resolve(PositionProvider)
    transformer = transformer_cls(positions, target_line)
    patched_module = wrapper.visit(transformer)
    changed = bool(getattr(transformer, "changed", False))
    patched = patched_module.code
    if strategy == "literal-secret-to-env" and changed:
        adder = _AddOsImport()
        patched = cst.parse_module(patched).visit(adder).code
    return patched, changed


def generate_patch(
    *, rel_path: str, source: str, rule_id: str, category: str, start_line: int
) -> GeneratedPatch | None:
    """Produce a deterministic patch for a supported rule, else ``None``.

    ``None`` is a first-class answer: CodeGuard does not invent fixes. The caller
    turns it into an explanatory 409 rather than a bogus diff.
    """
    strategy = RULES_WITH_PATCH.get(rule_id)
    if strategy is None:
        return None
    transformer_cls, requires_review, description = STRATEGIES[strategy]

    try:
        patched, changed = _transform(source, transformer_cls, start_line, strategy)
    except (cst.CSTValidationError, cst.ParserSyntaxError, RecursionError) as exc:
        raise PatchGenerationError(f"could not rewrite {rel_path}:{start_line}: {exc}") from exc

    if not changed or patched == source:
        return None

    try:
        ast.parse(patched, filename=rel_path)
    except SyntaxError as exc:
        raise PatchGenerationError(f"generated patch does not parse: {exc}") from exc

    # Idempotency: a second pass must be a no-op, otherwise the rewrite would keep
    # producing diffs instead of converging (a sign of a bad transform).
    try:
        _, changed_again = _transform(patched, transformer_cls, start_line, strategy)
    except (cst.CSTValidationError, cst.ParserSyntaxError, RecursionError) as exc:
        raise PatchGenerationError(f"generated patch could not be re-parsed: {exc}") from exc
    if changed_again:
        raise PatchGenerationError("generated rewrite is not idempotent; refusing to propose it")

    return GeneratedPatch(
        rule_id=rule_id,
        strategy=strategy,
        description=description,
        original_source=source,
        patched_source=patched,
        unified_diff=make_unified_diff(source, patched, rel_path),
        requires_review=requires_review,
    )


def no_patch_reason(rule_id: str, category: str) -> str:
    return NO_PATCH_REASONS.get(
        rule_id,
        "No deterministic rewrite is available for this rule. Apply the guidance manually; an AI-assisted "
        "proposal is never written without your review.",
    )
