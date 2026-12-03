"""Isolated validation of a proposed patch.

The real repository is never touched here. The project (or, for very large
repositories, just the affected file) is copied into a temporary directory, the
diff is applied there, syntax is checked with ``ast.parse``, the test suite is run
if one exists, and the deterministic scanner is re-run to prove the finding is
gone and nothing new appeared.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import libcst as cst

from backend.analysis.custom_ast_rules import analyze_source
from backend.analysis.gitleaks_runner import scan_text_for_secret_findings
from backend.ingestion.discovery import EXCLUDED_DIR_NAMES, ensure_within_root
from backend.ingestion.parser import read_source

MAX_COPY_BYTES = 200 * 1024 * 1024
TEST_TIMEOUT_SECONDS = 180

# Bandit ids map onto the custom rule that expresses the same weakness, so a
# re-scan can prove a Bandit finding was actually fixed.
BANDIT_TO_CUSTOM: dict[str, str] = {
    "B506": "CG-YAML",
    "B301": "CG-PICKLE",
    "B303": "CG-WEAKHASH",
    "B324": "CG-WEAKHASH",
    "B602": "CG-CMDI",
    "B605": "CG-OSCMD",
    "B608": "CG-SQLI",
    "B105": "CG-SECRET",
    "B107": "CG-SECRET",
}


@dataclass
class StepResult:
    stage: str
    ok: bool
    detail: str

    def as_dict(self) -> dict:
        return {"stage": self.stage, "ok": self.ok, "detail": self.detail}


@dataclass
class SandboxValidation:
    ok: bool
    syntax_ok: bool
    tests_ok: bool | None
    rescan_ok: bool
    target_resolved: bool
    new_findings: list[str] = field(default_factory=list)
    summary: str = ""
    steps: list[StepResult] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "syntax_ok": self.syntax_ok,
            "tests_ok": self.tests_ok,
            "rescan_ok": self.rescan_ok,
            "target_resolved": self.target_resolved,
            "new_findings": self.new_findings,
            "summary": self.summary,
            "steps": [step.as_dict() for step in self.steps],
        }


def _target_rule_ids(rule_id: str) -> set[str]:
    mapped = BANDIT_TO_CUSTOM.get(rule_id, rule_id)
    return {rule_id, mapped}


def _scan_source(rel_path: str, source: str, *, include_secrets: bool) -> list[tuple[str, str, int]]:
    """Deterministic re-scan of in-memory source: ``(rule_id, category, line)``."""
    results = [(f.rule_id, f.category, f.start_line) for f in analyze_source(rel_path, source)]
    if include_secrets:
        results.extend((f.rule_id, f.category, f.start_line) for f in scan_text_for_secret_findings(rel_path, source))
    return results


def _tree_size(root: Path, limit: int = MAX_COPY_BYTES) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in EXCLUDED_DIR_NAMES]
        for filename in filenames:
            try:
                total += (Path(dirpath) / filename).stat().st_size
            except OSError:
                continue
            if total > limit:
                return total
    return total


def _copy_project(root: Path, destination: Path) -> None:
    def ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if name.lower() in EXCLUDED_DIR_NAMES or name.endswith(".egg-info")}

    shutil.copytree(root, destination, ignore=ignore, symlinks=False, dirs_exist_ok=True)


def _find_tests(root: Path) -> list[Path]:
    hits: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in EXCLUDED_DIR_NAMES]
        for filename in filenames:
            if filename.endswith(".py") and (filename.startswith("test_") or filename.endswith("_test.py")):
                hits.append(Path(dirpath) / filename)
            if len(hits) >= 50:
                return hits
    return hits


PYTEST_ARGS: tuple[str, ...] = ("-q", "--no-header", "-p", "no:cacheprovider")


def _workspace_interpreter(workspace: Path) -> Path | None:
    """The project's own interpreter, which owns the project's test dependencies.

    Checked first in every mode: a repository that pins pytest belongs in its own
    environment, not in whatever happens to be on the host PATH.
    """
    for venv in (".venv", "venv"):
        for relative in (("Scripts", "python.exe"), ("bin", "python")):
            candidate = workspace.joinpath(venv, *relative)
            if candidate.is_file():
                return candidate
    return None


def pytest_command(workspace: Path) -> list[str] | None:
    """Build the pytest argv, or ``None`` when no usable interpreter exists.

    Inside the packaged desktop app ``sys.executable`` is ``aegis-engine.exe``: a
    PyInstaller build of this project's own Typer CLI. ``[sys.executable, "-m",
    "pytest"]`` therefore passes ``-m`` to that CLI, which has no such option,
    exits 2, and made every validated patch look like a test failure. Only the
    unfrozen process is known to be a real Python interpreter.
    """
    interpreter = _workspace_interpreter(workspace)
    if interpreter is not None:
        return [str(interpreter), "-m", "pytest", *PYTEST_ARGS]

    if not getattr(sys, "frozen", False):
        return [sys.executable, "-m", "pytest", *PYTEST_ARGS]

    pytest_bin = shutil.which("pytest")
    if pytest_bin:
        return [pytest_bin, *PYTEST_ARGS]

    python_bin = shutil.which("python") or shutil.which("python3")
    if python_bin:
        return [python_bin, "-m", "pytest", *PYTEST_ARGS]

    return None


def _run_pytest(workspace: Path, timeout: float) -> tuple[bool | None, str]:
    tests = _find_tests(workspace)
    if not tests:
        return None, "no test files discovered in the target project; test step skipped"

    command = pytest_command(workspace)
    if command is None:
        # Not a patch failure: this host simply has no interpreter to run the
        # suite with, so the step is skipped and said so out loud.
        return None, "pytest interpreter not found in workspace or PATH"
    command.append(str(workspace))

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(workspace) + os.pathsep + env.get("PYTHONPATH", "")
    try:
        completed = subprocess.run(  # noqa: S603 - explicit argv, shell=False
            command,
            cwd=str(workspace),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return False, f"pytest exceeded the {int(timeout)}s timeout"
    except OSError as exc:
        return False, f"pytest could not start: {exc}"

    tail = (completed.stdout or "").strip().splitlines()[-3:]
    detail = " | ".join(tail) if tail else f"exit code {completed.returncode}"
    if completed.returncode == 5:  # no tests collected
        return None, f"pytest collected no tests: {detail}"
    return completed.returncode == 0, detail


def validate_patch(
    *,
    root: Path,
    rel_path: str,
    unified_diff: str,
    rule_id: str,
    category: str,
    run_tests: bool = True,
    timeout: float = TEST_TIMEOUT_SECONDS,
) -> SandboxValidation:
    steps: list[StepResult] = []
    root = root.resolve()

    # 1. Path containment ------------------------------------------------
    try:
        target = ensure_within_root(root, rel_path)
    except ValueError as exc:
        return SandboxValidation(
            ok=False,
            syntax_ok=False,
            tests_ok=None,
            rescan_ok=False,
            target_resolved=False,
            summary=f"refused: {exc}",
            steps=[StepResult("path_containment", False, str(exc))],
        )
    steps.append(StepResult("path_containment", True, f"{rel_path} is inside the scan root"))
    if not target.is_file():
        return SandboxValidation(
            ok=False,
            syntax_ok=False,
            tests_ok=None,
            rescan_ok=False,
            target_resolved=False,
            summary="refused: target file does not exist",
            steps=[*steps, StepResult("target_file", False, str(target))],
        )

    try:
        original = read_source(target)
    except (OSError, ValueError) as exc:
        return SandboxValidation(
            ok=False,
            syntax_ok=False,
            tests_ok=None,
            rescan_ok=False,
            target_resolved=False,
            summary=f"refused: cannot read target ({exc})",
            steps=[*steps, StepResult("target_file", False, str(exc))],
        )

    # 2. Apply diff in memory -------------------------------------------
    # Imported here rather than at module scope: `backend.remediation.manager`
    # imports `validate_patch` from this module, so a top-level import of the
    # remediation package closed the cycle and broke any code that imported
    # `backend.sandbox.validator` first.
    from backend.remediation.patch_generator import PatchApplyError, apply_unified_diff

    try:
        patched = apply_unified_diff(original, unified_diff)
    except PatchApplyError as exc:
        steps.append(StepResult("apply_diff", False, str(exc)))
        return SandboxValidation(
            ok=False,
            syntax_ok=False,
            tests_ok=None,
            rescan_ok=False,
            target_resolved=False,
            summary=f"diff does not apply: {exc}",
            steps=steps,
        )
    if patched == original:
        steps.append(StepResult("apply_diff", False, "diff produced no change"))
        return SandboxValidation(
            ok=False,
            syntax_ok=False,
            tests_ok=None,
            rescan_ok=False,
            target_resolved=False,
            summary="diff produced no change",
            steps=steps,
        )
    steps.append(StepResult("apply_diff", True, "hunks applied cleanly in memory"))

    # 3. Syntax ----------------------------------------------------------
    syntax_ok = True
    try:
        ast.parse(patched, filename=rel_path)
        cst.parse_module(patched)  # the formatter-level parser must accept it too
        steps.append(StepResult("syntax", True, "ast.parse and libcst.parse_module succeeded"))
    except SyntaxError as exc:
        syntax_ok = False
        steps.append(StepResult("syntax", False, f"SyntaxError: {exc.msg} (line {exc.lineno})"))
    except Exception as exc:  # noqa: BLE001 - libcst raises its own parser errors
        syntax_ok = False
        steps.append(StepResult("syntax", False, f"LibCST parse error: {type(exc).__name__}: {exc}"))

    # 4. Isolated workspace ---------------------------------------------
    tests_ok: bool | None = None
    with tempfile.TemporaryDirectory(prefix="aegis-sandbox-") as tmp:
        workspace = Path(tmp)
        project = workspace / "project"
        try:
            if _tree_size(root) > MAX_COPY_BYTES:
                project.mkdir(parents=True, exist_ok=True)
                sandbox_file = project / rel_path
                sandbox_file.parent.mkdir(parents=True, exist_ok=True)
                sandbox_file.write_text(patched, encoding="utf-8")
                steps.append(
                    StepResult(
                        "workspace",
                        True,
                        "repository larger than 200 MB: validated the affected file in isolation",
                    )
                )
                tests_skipped_reason = "large repository: tests were not run in an isolated copy"
                tests_ok = None
            else:
                _copy_project(root, project)
                sandbox_file = project / rel_path
                sandbox_file.write_text(patched, encoding="utf-8")
                steps.append(StepResult("workspace", True, "project copied to a temporary directory"))
                tests_skipped_reason = ""

            if syntax_ok and run_tests and not tests_skipped_reason:
                tests_ok, detail = _run_pytest(project, timeout)
                label = "skipped" if tests_ok is None else ("passed" if tests_ok else "failed")
                steps.append(StepResult("tests", tests_ok is not False, f"{label}: {detail}"))
            elif tests_skipped_reason:
                steps.append(StepResult("tests", True, tests_skipped_reason))
        except OSError as exc:
            steps.append(StepResult("workspace", False, f"could not prepare sandbox: {exc}"))

    # 5. Independent deterministic re-scan ------------------------------
    before = _scan_source(rel_path, original, include_secrets=category == "hardcoded-secret")
    after = _scan_source(rel_path, patched, include_secrets=category == "hardcoded-secret")
    target_ids = _target_rule_ids(rule_id)

    # Count-based resolution: line numbers shift when a patch adds imports, and a file
    # can legitimately contain several instances of the same rule (three secrets in one
    # module). The target is resolved when fewer instances remain than before, which is
    # robust to both, and still fails when the patch did nothing.
    before_target = [item for item in before if item[0] in target_ids]
    remaining = [item for item in after if item[0] in target_ids]
    target_resolved = len(remaining) < len(before_target)

    before_counts: dict[tuple[str, str], int] = {}
    for rid, cat, _line in before:
        before_counts[(rid, cat)] = before_counts.get((rid, cat), 0) + 1
    after_counts: dict[tuple[str, str], int] = {}
    for rid, cat, _line in after:
        after_counts[(rid, cat)] = after_counts.get((rid, cat), 0) + 1

    new_findings = [
        f"{rid} ({cat}) x{after_counts[(rid, cat)]}"
        for (rid, cat), count in after_counts.items()
        if count > before_counts.get((rid, cat), 0)
    ]
    rescan_ok = target_resolved and not new_findings
    steps.append(
        StepResult(
            "rescan",
            rescan_ok,
            (
                f"target {rule_id} resolved ({len(before_target)} -> {len(remaining)}); no new findings"
                if rescan_ok
                else (
                    f"resolved={target_resolved} ({len(before_target)} -> {len(remaining)}); "
                    f"new findings={new_findings or 'none'}"
                )
            ),
        )
    )

    ok = syntax_ok and rescan_ok and tests_ok is not False
    summary_bits = [
        f"syntax={'ok' if syntax_ok else 'FAILED'}",
        f"tests={'skipped' if tests_ok is None else ('ok' if tests_ok else 'FAILED')}",
        f"rescan={'verified' if rescan_ok else 'FAILED'}",
    ]
    summary = f"{'PASS' if ok else 'FAIL'} - " + ", ".join(summary_bits)

    return SandboxValidation(
        ok=ok,
        syntax_ok=syntax_ok,
        tests_ok=tests_ok,
        rescan_ok=rescan_ok,
        target_resolved=target_resolved,
        new_findings=new_findings,
        summary=summary,
        steps=steps,
    )
