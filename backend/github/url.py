"""Strict validation of GitHub repository URLs.

The auditor shells out to ``git``, so the URL is an injection surface: a
``file://`` or ``ssh://`` value would turn a "remote audit" into a read of the
local disk, and a path with ``..`` could escape the clone directory. Only
``https://github.com/<owner>/<repo>`` is accepted, and the owner/repo segments are
re-validated as GitHub identifiers.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

ALLOWED_HOSTS = frozenset({"github.com", "www.github.com"})
SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98})$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,118}$")


class GitHubUrlError(ValueError):
    """Raised when a repository URL is not a plain github.com https URL."""


def parse_repo_url(repo_url: str) -> tuple[str, str]:
    """Return ``(owner, repo)`` or raise :class:`GitHubUrlError`."""
    if not isinstance(repo_url, str) or not repo_url.strip():
        raise GitHubUrlError("repo_url is required")

    raw = repo_url.strip()
    if len(raw) > 300:
        raise GitHubUrlError("repo_url is too long")
    if any(character in raw for character in ("\n", "\r", "\t", "\0")):
        raise GitHubUrlError("repo_url contains control characters")

    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise GitHubUrlError("repo_url must use https:// (file://, ssh:// and git:// are rejected)")
    if parsed.hostname is None or parsed.hostname.lower() not in ALLOWED_HOSTS:
        raise GitHubUrlError("repo_url must point at github.com")
    if parsed.username or parsed.password:
        raise GitHubUrlError("repo_url must not embed credentials")
    if parsed.query or parsed.fragment:
        raise GitHubUrlError("repo_url must not contain a query string or fragment")

    segments = [unquote(part) for part in parsed.path.split("/") if part]
    if len(segments) != 2:
        raise GitHubUrlError("repo_url must be https://github.com/<owner>/<repo>")

    owner, repo = segments
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if repo in {"", ".", ".."} or owner in {"", ".", ".."}:
        raise GitHubUrlError("repo_url has an invalid owner or repository name")
    if not SEGMENT_RE.match(owner) or not SEGMENT_RE.match(repo):
        raise GitHubUrlError("owner and repository names may only contain letters, digits, '.', '_' and '-'")

    return owner, repo


def canonical_repo_url(repo_url: str) -> str:
    """Normalised clone URL (no ``.git`` suffix, no trailing slash)."""
    owner, repo = parse_repo_url(repo_url)
    return f"https://github.com/{owner}/{repo}"


def validate_branch(branch: str) -> str:
    """Reject anything that could be read as a git flag or a path escape."""
    candidate = (branch or "").strip() or "main"
    if candidate.startswith("-") or ".." in candidate or not BRANCH_RE.match(candidate):
        raise GitHubUrlError("branch contains characters that are not allowed")
    return candidate
