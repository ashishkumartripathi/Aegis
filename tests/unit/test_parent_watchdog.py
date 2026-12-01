"""Parent-PID watchdog: the sidecar must never outlive the desktop shell.

The behaviour that matters is the one that used to leak processes: Tauri is force
killed, no cleanup runs, and ``codeguard-engine`` keeps the port open. These tests
exercise the real syscall path against real child processes rather than mocking
``pid_alive``, so a platform regression is caught rather than hidden.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from backend.runtime import watchdog
from backend.runtime.watchdog import (
    pid_alive,
    resolve_parent_pid,
    start_parent_watchdog,
    stop_parent_watchdog,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _reset_watchdog_state(monkeypatch):
    """Isolate the module and make it impossible for a test to kill pytest.

    A real watchdog armed against a stand-in parent calls ``os._exit(0)`` the
    moment that parent dies - which would take the whole test session down with
    exit code 0 and *no* summary line. Two things prevent that: the exit hook is
    replaced with a recorder, and any thread a test started is joined while the
    recorder is still installed.
    """
    monkeypatch.delenv(watchdog.PARENT_PID_ENV, raising=False)
    monkeypatch.setattr(watchdog, "_thread", None)
    monkeypatch.setattr(watchdog, "_watched_pid", None)
    exits: list[int] = []
    monkeypatch.setattr(watchdog, "_exit_now", lambda: exits.append(1))

    yield exits

    # Teardown runs before monkeypatch restores the real os._exit path.
    assert stop_parent_watchdog() is True


@pytest.fixture
def sleeping_child():
    """A real child process that lives until the test kills it."""
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Give the OS a moment to finish exec so the PID is observable.
        deadline = time.time() + 10
        while time.time() < deadline and not pid_alive(process.pid):
            time.sleep(0.02)
        yield process
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)


# -- resolving the PID -------------------------------------------------------


def test_environment_variable_supplies_the_pid(monkeypatch) -> None:
    monkeypatch.setenv(watchdog.PARENT_PID_ENV, "4321")
    assert resolve_parent_pid() == 4321


def test_explicit_argument_wins_over_the_environment(monkeypatch) -> None:
    monkeypatch.setenv(watchdog.PARENT_PID_ENV, "4321")
    assert resolve_parent_pid(1234) == 1234


@pytest.mark.parametrize("raw", ["", "   ", "not-a-pid", "12.5"])
def test_malformed_environment_value_is_ignored(monkeypatch, raw: str) -> None:
    monkeypatch.setenv(watchdog.PARENT_PID_ENV, raw)
    assert resolve_parent_pid() is None


@pytest.mark.parametrize("value", [0, -5])
def test_non_positive_pid_is_rejected(value: int) -> None:
    assert resolve_parent_pid(value) is None


def test_own_pid_is_rejected() -> None:
    """Watching ourselves would never fire and would mislead the operator."""
    assert resolve_parent_pid(os.getpid()) is None


def test_no_parent_pid_means_no_thread() -> None:
    assert start_parent_watchdog() is None
    assert not [t for t in threading.enumerate() if t.name == "codeguard-parent-watchdog"]


# -- liveness probe ----------------------------------------------------------


def test_own_process_is_alive() -> None:
    assert pid_alive(os.getpid()) is True


def test_live_child_is_alive(sleeping_child) -> None:
    assert pid_alive(sleeping_child.pid) is True


def test_exited_child_is_not_alive() -> None:
    process = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    process.wait(timeout=30)
    pid = process.pid
    # The PID may briefly linger as a zombie on some platforms; wait it out.
    deadline = time.time() + 5
    while time.time() < deadline and pid_alive(pid):
        time.sleep(0.02)
    assert pid_alive(pid) is False


def test_zero_pid_is_never_alive() -> None:
    assert pid_alive(0) is False


# -- the watchdog loop -------------------------------------------------------


def test_watchdog_fires_once_the_parent_disappears(sleeping_child) -> None:
    fired = threading.Event()
    seen: list[int] = []

    def on_dead(pid: int) -> None:
        seen.append(pid)
        fired.set()

    assert start_parent_watchdog(sleeping_child.pid, interval=0.05, on_dead=on_dead) == sleeping_child.pid
    time.sleep(0.2)
    assert not fired.is_set(), "watchdog fired while the parent was still running"

    sleeping_child.kill()
    sleeping_child.wait(timeout=10)

    assert fired.wait(10), "watchdog never noticed the parent had exited"
    assert seen == [sleeping_child.pid]


def test_arming_twice_starts_one_thread(sleeping_child) -> None:
    first = start_parent_watchdog(sleeping_child.pid, interval=0.05)
    second = start_parent_watchdog(sleeping_child.pid, interval=0.05)
    assert first == second == sleeping_child.pid
    threads = [t for t in threading.enumerate() if t.name == "codeguard-parent-watchdog"]
    assert len(threads) == 1


def test_watchdog_thread_is_a_daemon(sleeping_child) -> None:
    """A non-daemon thread would block interpreter shutdown."""
    start_parent_watchdog(sleeping_child.pid, interval=0.05)
    threads = [t for t in threading.enumerate() if t.name == "codeguard-parent-watchdog"]
    assert threads and threads[0].daemon is True


def test_disarming_stops_the_thread_and_allows_rearming(sleeping_child) -> None:
    assert start_parent_watchdog(sleeping_child.pid, interval=0.05) == sleeping_child.pid
    assert stop_parent_watchdog() is True
    assert not [t for t in threading.enumerate() if t.name == "codeguard-parent-watchdog"]

    assert start_parent_watchdog(sleeping_child.pid, interval=0.05) == sleeping_child.pid


def test_exit_path_runs_once_and_then_stops(monkeypatch) -> None:
    """Guard against a stubbed exit hook turning the loop into a spin."""
    exits: list[int] = []
    monkeypatch.setattr(watchdog, "pid_alive", lambda pid: False)
    monkeypatch.setattr(watchdog, "_exit_now", lambda: exits.append(1))

    watchdog._watch(424242, 0.01, None, threading.Event())  # type: ignore[arg-type]

    assert exits == [1]


def test_poll_failures_do_not_kill_the_engine(monkeypatch, sleeping_child) -> None:
    """A transient syscall error must be retried, never treated as "parent gone"."""
    calls = {"n": 0}
    real = watchdog.pid_alive

    def flaky(pid: int) -> bool:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("simulated probe failure")
        return real(pid)

    monkeypatch.setattr(watchdog, "pid_alive", flaky)
    fired = threading.Event()
    start_parent_watchdog(sleeping_child.pid, interval=0.05, on_dead=lambda _pid: fired.set())

    time.sleep(0.4)
    assert calls["n"] >= 2, "watchdog stopped polling after one failed probe"
    assert not fired.is_set()


# -- CLI wiring --------------------------------------------------------------


def test_serve_accepts_the_flag_and_arms_the_watchdog(sleeping_child, monkeypatch) -> None:
    """`--parent-pid` must be a real Typer option, not an argv hack."""
    import uvicorn
    from typer.testing import CliRunner

    from cli.main import app

    served: dict[str, object] = {}
    armed: list[int | None] = []

    # Stub the arming call: the CLI test proves the wiring, and a live watchdog
    # thread here would call os._exit(0) and kill pytest when the child dies.
    monkeypatch.setattr(
        "backend.runtime.watchdog.start_parent_watchdog", lambda pid=None, **_: armed.append(pid) or pid
    )
    monkeypatch.setattr(uvicorn, "run", lambda target, **kwargs: served.update(target=target, kwargs=kwargs))

    result = CliRunner().invoke(
        app,
        ["serve", "--port", "8123", "--parent-pid", str(sleeping_child.pid)],
    )

    assert result.exit_code == 0, result.output
    assert armed == [sleeping_child.pid], "the CLI did not forward --parent-pid"
    assert f"pid {sleeping_child.pid}" in result.output
    assert served["target"] == "backend.api.main:app"
    assert served["kwargs"]["port"] == 8123  # type: ignore[index]


def test_serve_passes_no_pid_when_the_flag_is_absent(monkeypatch) -> None:
    import uvicorn
    from typer.testing import CliRunner

    from cli.main import app

    armed: list[int | None] = []
    monkeypatch.setattr(
        "backend.runtime.watchdog.start_parent_watchdog", lambda pid=None, **_: armed.append(pid) or None
    )
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)

    result = CliRunner().invoke(app, ["serve", "--port", "8124"])

    assert result.exit_code == 0, result.output
    assert armed == [None]
    assert "Parent watchdog" not in result.output
