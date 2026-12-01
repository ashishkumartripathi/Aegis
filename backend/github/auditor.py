"""End-to-end GitHub repository audit: clone, scan, map, persist.

The offline guard lives here rather than in the route so the API, the CLI and the
MCP server all refuse remote work for exactly the same reason and with the same
message.
"""

from __future__ import annotations

from dataclasses import dataclass

from backend.config import get_settings
from backend.github.agents_map import build_agents_md
from backend.github.cloner import CloneError, clone_repository
from backend.github.url import canonical_repo_url, parse_repo_url
from backend.pipeline import run_scan
from backend.schemas.contracts import ScanReport, ScanRequest
from backend.storage.database import Database


class OfflineModeError(RuntimeError):
    """Remote auditing is disabled while ``offline_only`` is true."""


@dataclass(frozen=True)
class AuditResult:
    report: ScanReport
    repo_url: str
    branch: str
    owner: str
    repo: str
    agents_md: str | None
    files_cloned: int


def audit_github_repo(
    repo_url: str,
    branch: str = "main",
    github_token: str | None = None,
    *,
    db: Database | None = None,
    generate_agents_md: bool = True,
    offline_only: bool | None = None,
    timeout: float = 60.0,
) -> AuditResult:
    """Clone ``repo_url``, run the full pipeline and persist the scan."""
    # Order matters: a malformed URL is a 400 whatever the mode, so validate first.
    owner, repo = parse_repo_url(repo_url)  # raises GitHubUrlError -> HTTP 400

    offline = get_settings().offline_only if offline_only is None else offline_only
    if offline:
        raise OfflineModeError(
            "Remote repository audits are disabled by offline-only mode. "
            "Set CODEGUARD_OFFLINE_ONLY=false (or pass offline_only=False) to audit a GitHub URL."
        )
    database = db or Database()

    with clone_repository(repo_url, branch=branch, token=github_token, timeout=timeout) as clone:
        request = ScanRequest(
            target_path=str(clone.path), offline_only=False, enable_ai=False, external_ai_consent=False
        )
        outcome = run_scan(request, database)
        report = outcome.report
        report.source_type = "github"
        report.repo_url = canonical_repo_url(repo_url)
        database.save_report(report)

        agents_md = None
        if generate_agents_md:
            agents_md = build_agents_md(clone.path, title=f"{owner}/{repo}")

        return AuditResult(
            report=report,
            repo_url=report.repo_url or canonical_repo_url(repo_url),
            branch=clone.branch,
            owner=owner,
            repo=repo,
            agents_md=agents_md,
            files_cloned=report.metrics.files_scanned,
        )


__all__ = ["AuditResult", "CloneError", "OfflineModeError", "audit_github_repo"]
