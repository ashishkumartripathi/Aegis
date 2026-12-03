"""How the sandbox locates pytest.

The packaged desktop app runs this code inside a frozen PyInstaller build, where
`sys.executable` is `aegis-engine.exe` — the project's own Typer CLI. Handing it
`-m pytest` produced `exit code 2` on every patch, which read as "tests failed"
when in fact no test runner had been started at all.

These tests pin the resolution order and, most importantly, that the frozen
process never treats its own executable as a Python interpreter.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from backend.sandbox import validator

SIDECAR = "C:\\Program Files\\Aegis\\aegis-engine.exe"


def _workspace(tmp_path: Path, *, venv: str | None = None, tests: bool = False) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    if venv == "dot":
        interpreter = root / ".venv" / "bin" / "python"
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text("", encoding="utf-8")
    elif venv == "plain":
        interpreter = root / "venv" / "Scripts" / "python.exe"
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text("", encoding="utf-8")
    if tests:
        (root / "test_sample.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    return root


@pytest.fixture
def frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend to be the packaged sidecar rather than the pytest process."""
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", SIDECAR, raising=False)


def test_workspace_venv_wins_over_everything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A project's own environment has the project's test dependencies."""
    workspace = _workspace(tmp_path, venv="dot")
    monkeypatch.setattr(validator.shutil, "which", lambda _name: "/usr/local/bin/pytest")

    command = validator.pytest_command(workspace)

    assert command is not None
    assert Path(command[0]) == workspace / ".venv" / "bin" / "python"
    assert command[1:3] == ["-m", "pytest"]


def test_plain_venv_directory_is_also_detected(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path, venv="plain")

    command = validator.pytest_command(workspace)

    assert command is not None
    assert Path(command[0]) == workspace / "venv" / "Scripts" / "python.exe"


def test_unfrozen_process_uses_its_own_interpreter(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)

    command = validator.pytest_command(workspace)

    assert command == [sys.executable, "-m", "pytest", *validator.PYTEST_ARGS]


def test_frozen_sidecar_never_passes_dash_m_to_itself(
    tmp_path: Path, frozen: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The regression: `aegis-engine.exe -m pytest` exits 2 before pytest exists."""
    workspace = _workspace(tmp_path)
    monkeypatch.setattr(validator.shutil, "which", lambda name: "/opt/py/bin/pytest" if name == "pytest" else None)

    command = validator.pytest_command(workspace)

    assert command is not None
    assert command[0] == "/opt/py/bin/pytest"
    assert "-m" not in command, "a console script must be invoked directly"
    assert SIDECAR not in command


def test_frozen_falls_back_to_a_host_python(
    tmp_path: Path, frozen: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = _workspace(tmp_path)
    monkeypatch.setattr(validator.shutil, "which", lambda name: "/usr/bin/python3" if name == "python3" else None)

    command = validator.pytest_command(workspace)

    assert command == ["/usr/bin/python3", "-m", "pytest", *validator.PYTEST_ARGS]


def test_frozen_without_any_runner_says_so(
    tmp_path: Path, frozen: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No interpreter anywhere must skip the step with a readable reason."""
    workspace = _workspace(tmp_path, tests=True)
    monkeypatch.setattr(validator.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        validator.subprocess, "run", lambda *a, **k: pytest.fail("must not start a process")
    )

    assert validator.pytest_command(workspace) is None

    ok, detail = validator._run_pytest(workspace, timeout=10)

    assert ok is None, "a missing interpreter is a skip, not a failed patch"
    assert detail == "pytest interpreter not found in workspace or PATH"


def test_run_pytest_invokes_the_resolved_runner(
    tmp_path: Path, frozen: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: the argv that reaches subprocess never starts with the sidecar."""
    workspace = _workspace(tmp_path, tests=True)
    monkeypatch.setattr(validator.shutil, "which", lambda name: "/opt/py/bin/pytest" if name == "pytest" else None)

    captured: dict[str, list[str]] = {}

    def fake_run(command, **kwargs):  # noqa: ANN001 - mirrors subprocess.run signature
        captured["command"] = list(command)
        return subprocess.CompletedProcess(command, 0, stdout="2 passed in 0.03s\n", stderr="")

    monkeypatch.setattr(validator.subprocess, "run", fake_run)

    ok, detail = validator._run_pytest(workspace, timeout=10)

    assert ok is True, detail
    command = captured["command"]
    assert command[0] == "/opt/py/bin/pytest"
    assert command[0] != SIDECAR
    assert command[-1] == str(workspace)
