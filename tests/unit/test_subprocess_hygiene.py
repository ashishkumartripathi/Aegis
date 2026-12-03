"""Guard against `shell=True` with an argument list.

On POSIX, `subprocess.run(["npm", "run", "build"], shell=True)` passes only
`args[0]` to `sh -c` and leaves the rest as positional parameters, so the command
that actually runs is bare `npm`. On Windows the same call joins the list into
one command line and works. That asymmetry turned every Linux CI run red while
all local tests passed, so it is checked structurally here rather than by
waiting for a red build.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCANNED_DIRS = ("backend", "cli", "tests")
SHELL_CALLS = {"run", "call", "check_output", "check_call", "Popen", "getoutput"}


def _shell_true(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
            return keyword.value.value is True
    return False


def _offending_calls() -> list[str]:
    findings: list[str] = []
    for directory in SCANNED_DIRS:
        for path in (REPO_ROOT / directory).rglob("*.py"):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name not in SHELL_CALLS or not _shell_true(node):
                    continue
                if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                    relative = path.relative_to(REPO_ROOT)
                    findings.append(f"{relative}:{node.lineno}")
    return findings


@pytest.mark.parametrize("directory", SCANNED_DIRS)
def test_no_shell_true_with_an_argument_list(directory: str) -> None:
    assert (REPO_ROOT / directory).is_dir(), directory
    offending = [item for item in _offending_calls() if item.startswith(directory)]
    assert offending == [], (
        "shell=True with a list runs only the first element on POSIX; "
        f"pass a single command string instead: {offending}"
    )
