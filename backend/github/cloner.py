"""Shallow, token-safe cloning into a throwaway directory.

Three rules:

1. the token never appears in ``argv`` (it would show up in any process list) —
   it is passed through a private ``GIT_ASKPASS`` shim and an environment
   variable that exists only for the child process;
2. the clone is bounded by a timeout, so a hung remote cannot pin the worker;
3. the workspace is a ``TemporaryDirectory`` inside a context manager, so the
   bytes are removed even when the caller raises.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from backend.github.url import canonical_repo_url, parse_repo_url, validate_branch

DEFAULT_TIMEOUT = 60.0

# A POSIX shim: git calls the helper twice (username, then password).
_ASKPASS = """#!/bin/sh
case "$1" in
  Username*|username*) printf '%s' "x-access-token" ;;
  *) printf '%s' "${CODEGUARD_GIT_TOKEN}" ;;
esac
"""


class CloneError(RuntimeError):
    """Raised when git refuses to clone (bad branch, private repo, timeout)."""


@dataclass(frozen=True)
class CloneResult:
    path: Path
    repo_url: str
    owner: str
    repo: str
    branch: str


def _prepare_env(token: str | None, folder: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_CONFIG")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    if token:
        shim = folder / ".codeguard-askpass.sh"
        shim.write_text(_ASKPASS, encoding="utf-8")
        try:
            shim.chmod(0o700)
        except OSError:  # pragma: no cover - filesystems without POSIX modes
            pass
        env["GIT_ASKPASS"] = str(shim)
        env["CODEGUARD_GIT_TOKEN"] = token
    return env


def _scrub(message: str, token: str | None) -> str:
    text = (message or "").strip()
    if token:
        text = text.replace(token, "[REDACTED_TOKEN]")
    return text[-800:]


@contextmanager
def clone_repository(
    repo_url: str,
    branch: str = "main",
    token: str | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    git: str = "git",
) -> Iterator[CloneResult]:
    """Clone ``repo_url`` at ``branch`` into a temporary directory."""
    owner, repo = parse_repo_url(repo_url)
    safe_branch = validate_branch(branch)
    url = canonical_repo_url(repo_url) + ".git"

    with tempfile.TemporaryDirectory(prefix="codeguard-github-") as tmp:
        workspace = Path(tmp)
        destination = workspace / f"{owner}-{repo}"
        args = [
            git,
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--branch",
            safe_branch,
            "--no-tags",
            "--config",
            "credential.helper=",
            url,
            str(destination),
        ]
        try:
            completed = run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_prepare_env(token, workspace),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CloneError(f"git clone timed out after {timeout:.0f}s") from exc
        except OSError as exc:
            raise CloneError(f"git is not available: {type(exc).__name__}") from exc

        if completed.returncode != 0:
            detail = _scrub(getattr(completed, "stderr", "") or getattr(completed, "stdout", ""), token)
            raise CloneError(f"git clone failed: {detail or 'unknown git error'}")

        yield CloneResult(
            path=destination, repo_url=canonical_repo_url(repo_url), owner=owner, repo=repo, branch=safe_branch
        )
