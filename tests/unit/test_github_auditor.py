"""Online GitHub auditing: URL validation, offline guard, token hygiene, cleanup."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from backend.github import auditor
from backend.github.agents_map import build_agents_md
from backend.github.cloner import CloneError, clone_repository
from backend.github.url import GitHubUrlError, canonical_repo_url, parse_repo_url, validate_branch

GOOD_URL = "https://github.com/acme/checkout-service"


def fake_git(files: dict[str, str] | None = None):
    """A stand-in for ``subprocess.run`` that materialises a cloned folder."""
    created: dict[str, object] = {}

    def _run(args, **kwargs):
        destination = Path(args[-1])
        destination.mkdir(parents=True, exist_ok=True)
        for name, content in (files or {"app.py": "import os\n"}).items():
            (destination / name).write_text(content, encoding="utf-8")
        created["args"] = list(args)
        created["env"] = dict(kwargs.get("env") or {})
        created["destination"] = destination
        return subprocess.CompletedProcess(args, 0, "", "")

    _run.created = created  # type: ignore[attr-defined]
    return _run


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/repo",          # not https
        "file:///etc/passwd",                    # local read attempt
        "git://github.com/acme/repo",            # unauthenticated protocol
        "ssh://git@github.com/acme/repo",        # ssh
        "https://gitlab.com/acme/repo",          # wrong host
        "https://github.com.evil.test/acme/repo",  # lookalike host
        "https://github.com/acme",               # missing repo
        "https://github.com/acme/repo/tree/main",  # extra path
        "https://user:pw@github.com/acme/repo",  # embedded credentials
        "https://github.com/acme/../etc",        # traversal
        "https://github.com/acme/repo?ref=x",    # query string
        "",
    ],
)
def test_rejects_unsafe_or_malformed_urls(url: str) -> None:
    with pytest.raises(GitHubUrlError):
        parse_repo_url(url)


def test_accepts_plain_and_dot_git_urls() -> None:
    assert parse_repo_url(GOOD_URL) == ("acme", "checkout-service")
    assert parse_repo_url(GOOD_URL + ".git") == ("acme", "checkout-service")
    assert canonical_repo_url(GOOD_URL + ".git") == GOOD_URL


@pytest.mark.parametrize("branch", ["-oops", "../../main", "main --upload-pack=x", "a" * 200])
def test_branch_validation_rejects_flags_and_traversal(branch: str) -> None:
    with pytest.raises(GitHubUrlError):
        validate_branch(branch)


def test_branch_validation_allows_normal_names() -> None:
    assert validate_branch("") == "main"
    assert validate_branch("feature/mcp-server") == "feature/mcp-server"


def test_offline_mode_blocks_the_remote_audit(db) -> None:
    with pytest.raises(auditor.OfflineModeError) as excinfo:
        auditor.audit_github_repo(GOOD_URL, offline_only=True, db=db)
    assert "offline" in str(excinfo.value).lower()


def test_clone_uses_a_temp_dir_and_removes_it(tmp_path: Path) -> None:
    runner = fake_git()
    with clone_repository(GOOD_URL, run=runner) as clone:
        inside = clone.path
        assert inside.is_dir()
        assert clone.owner == "acme" and clone.repo == "checkout-service"
        assert (inside / "app.py").exists()
    assert not inside.exists(), "temporary clone must be removed on exit"


def test_clone_passes_the_token_through_the_environment_only() -> None:
    runner = fake_git()
    token = "ghp_supersecretvalue1234567890"
    with clone_repository(GOOD_URL, token=token, run=runner) as clone:
        args = runner.created["args"]  # type: ignore[attr-defined]
        env = runner.created["env"]  # type: ignore[attr-defined]
        assert all(token not in part for part in args), "token must never appear in argv"
        assert env["CODEGUARD_GIT_TOKEN"] == token
        assert env["GIT_ASKPASS"].endswith(".codeguard-askpass.sh")
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        # The credential helper configured globally must be disabled for this clone.
        assert "credential.helper=" in args
        assert clone.path.is_dir()


def test_clone_failure_is_reported_without_the_token() -> None:
    token = "ghp_anothersecret9876543210"

    def failing(args, **kwargs):
        return subprocess.CompletedProcess(args, 128, "", f"fatal: auth failed for {token}")

    with pytest.raises(CloneError) as excinfo:
        with clone_repository(GOOD_URL, token=token, run=failing):
            pass
    assert token not in str(excinfo.value)
    assert "[REDACTED_TOKEN]" in str(excinfo.value)


def test_clone_timeout_is_reported() -> None:
    def slow(args, **kwargs):
        raise subprocess.TimeoutExpired(args, 60)

    with pytest.raises(CloneError) as excinfo:
        with clone_repository(GOOD_URL, run=slow):
            pass
    assert "timed out" in str(excinfo.value)


def test_audit_persists_provenance_and_agents_map(monkeypatch, db) -> None:
    runner = fake_git(
        {
            "app.py": "from fastapi import FastAPI\n\n\ndef main() -> None:\n    return None\n",
            "requirements.txt": "fastapi==0.110.0\n",
        }
    )

    def patched(repo_url, branch="main", token=None, **kwargs):
        return clone_repository(repo_url, branch, token, run=runner, **kwargs)

    monkeypatch.setattr(auditor, "clone_repository", patched)

    result = auditor.audit_github_repo(GOOD_URL, offline_only=False, db=db)

    assert result.repo_url == GOOD_URL
    assert result.branch == "main"
    assert result.report.source_type == "github"
    assert result.report.repo_url == GOOD_URL
    assert result.agents_md and "AGENTS.md" in result.agents_md

    stored = db.get_report(result.report.scan_id)
    assert stored is not None
    assert stored.source_type == "github"
    assert stored.repo_url == GOOD_URL
    assert db.list_scans()[0].scan_id == result.report.scan_id

    summaries = [row for row in db.list_scans() if row.scan_id == result.report.scan_id]
    assert summaries, "the GitHub scan must appear in history"


def test_agents_map_lists_real_modules(project_copy: Path) -> None:
    document = build_agents_md(project_copy, title="acme/demo")
    assert document.startswith("# AGENTS.md — acme/demo")
    assert "## Modules" in document
    assert "app.py" in document
    assert "import only the modules listed" in document.lower()


def test_agents_map_survives_a_syntax_error(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "good.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    document = build_agents_md(tmp_path)
    assert "good.py" in document
    assert "broken.py" in document  # still counted as a module file
