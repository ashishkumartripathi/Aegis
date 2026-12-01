"""Parent-process watchdog for the CodeGuard engine sidecar.

The desktop app spawns the frozen engine as a child process, so a normal quit is
already handled: Tauri kills the sidecar on ``RunEvent::Exit``. The failure mode
this module covers is a *forced* termination (Task Manager "End task", a crash, a
killed installer) where the parent dies without running any cleanup and the
sidecar would keep listening on ``127.0.0.1:8000`` forever.

The contract is deliberately small:

* the host passes its own PID via ``--parent-pid <pid>`` or ``CODEGUARD_PARENT_PID``;
* a daemon thread polls ``pid_alive()`` every :data:`POLL_INTERVAL_SECONDS`;
* the first poll that reports the parent gone calls ``os._exit(0)``.

``os._exit`` is intentional. The parent is already gone, nobody is left to serve,
and uvicorn's lifespan shutdown can block on in-flight requests that will never
return. Exiting the process immediately is the only way to guarantee the orphan
does not linger.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Callable, Optional

logger = logging.getLogger("codeguard.watchdog")

#: How often the watchdog re-checks the parent. Cheap (one syscall) and fast
#: enough that a crashed host leaves at most a two-second window.
POLL_INTERVAL_SECONDS = 2.0

#: Environment variable fallback, so a supervisor can arm the watchdog without
#: rewriting the command line.
PARENT_PID_ENV = "CODEGUARD_PARENT_PID"

_thread: Optional[threading.Thread] = None
_watched_pid: Optional[int] = None
_stop_event: Optional[threading.Event] = None
_lock = threading.Lock()


def resolve_parent_pid(explicit: Optional[int] = None) -> Optional[int]:
    """Return the PID to watch, preferring an explicit value over the environment.

    Returns ``None`` when there is nothing sensible to watch, which keeps a plain
    ``codeguard serve`` from starting a pointless thread.
    """
    candidate: Optional[int] = explicit

    if candidate is None:
        raw = os.environ.get(PARENT_PID_ENV, "").strip()
        if raw:
            try:
                candidate = int(raw)
            except ValueError:
                logger.warning("ignoring non-numeric %s=%r", PARENT_PID_ENV, raw)
                return None

    if candidate is None:
        return None
    if candidate <= 0:
        logger.warning("ignoring invalid parent pid %s", candidate)
        return None
    if candidate == os.getpid():
        # Watching ourselves would always report "alive" and never fire.
        logger.warning("ignoring parent pid %s: it is this process", candidate)
        return None
    return candidate


def _pid_alive_windows(pid: int) -> bool:
    """``OpenProcess`` + ``GetExitCodeProcess`` for Windows.

    ``PROCESS_QUERY_LIMITED_INFORMATION`` is used because it is the only mask
    granted to a non-elevated caller for processes it does not own. A handle that
    cannot be opened is either a dead PID (``ERROR_INVALID_PARAMETER``) or a live
    process we may not inspect (``ERROR_ACCESS_DENIED``) - the latter is treated
    as alive, so the sidecar never kills itself over a permission problem.
    """
    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    ERROR_ACCESS_DENIED = 5

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ctypes.get_last_error() == ERROR_ACCESS_DENIED

    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return True
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _pid_alive_posix(pid: int) -> bool:
    """Signal 0 is a pure existence probe: no permission is needed to send it."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but belongs to another user.
        return True
    except OSError:
        # Anything unexpected: assume alive rather than exiting a healthy engine.
        return True
    return True


def pid_alive(pid: int) -> bool:
    """Return ``True`` if ``pid`` is a running process."""
    if pid <= 0:
        return False
    if os.name == "nt":
        return _pid_alive_windows(pid)
    return _pid_alive_posix(pid)


def _watch(
    pid: int,
    interval: float,
    on_dead: Optional[Callable[[int], None]],
    stop: threading.Event,
) -> None:
    while not stop.wait(interval):
        try:
            alive = pid_alive(pid)
        except Exception:  # pragma: no cover - platform syscall blew up
            logger.exception("parent watchdog poll failed for pid %s", pid)
            continue

        if alive:
            continue

        logger.warning("parent pid %s is gone: shutting the engine down", pid)
        if on_dead is not None:
            on_dead(pid)
            return
        _exit_now()
        # `_exit_now` never returns in production. If it is stubbed out (tests,
        # embedding), stop watching instead of spinning on a dead PID.
        return


def _exit_now() -> None:
    """Terminate immediately, bypassing uvicorn's shutdown hooks."""
    try:
        logging.shutdown()
    except Exception:  # pragma: no cover - logging is already broken
        pass
    os._exit(0)


def start_parent_watchdog(
    parent_pid: Optional[int] = None,
    *,
    interval: float = POLL_INTERVAL_SECONDS,
    on_dead: Optional[Callable[[int], None]] = None,
) -> Optional[int]:
    """Arm the watchdog once; return the PID being watched (or ``None``).

    Idempotent: ``engine_entry`` arms it from the environment before Typer parses
    argv, and ``codeguard serve`` arms it from ``--parent-pid``. Whichever runs
    first wins, and the second call is a no-op instead of a second thread.
    """
    global _thread, _watched_pid, _stop_event

    pid = resolve_parent_pid(parent_pid)
    if pid is None:
        return None

    with _lock:
        if _thread is not None and _thread.is_alive():
            return _watched_pid
        stop = threading.Event()
        thread = threading.Thread(
            target=_watch,
            args=(pid, interval, on_dead, stop),
            name="codeguard-parent-watchdog",
            daemon=True,
        )
        thread.start()
        _thread = thread
        _watched_pid = pid
        _stop_event = stop

    logger.info("parent watchdog armed: pid %s, interval %.1fs", pid, interval)
    return pid


def stop_parent_watchdog(timeout: float = 5.0) -> bool:
    """Disarm a running watchdog without exiting. Returns ``True`` if it stopped.

    A production run never needs this: the thread is a daemon and dies with the
    process. Tests and embedders do, because "leave a thread polling a PID" makes
    a suite non-deterministic.
    """
    global _thread, _watched_pid, _stop_event

    with _lock:
        thread, stop = _thread, _stop_event
        _thread = None
        _watched_pid = None
        _stop_event = None

    if stop is not None:
        stop.set()
    if thread is not None and thread.is_alive():
        thread.join(timeout=timeout)
        return not thread.is_alive()
    return True
