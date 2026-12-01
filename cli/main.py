"""CodeGuard AI command line interface (Typer + Rich)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from backend.analysis.base import SEVERITY_ORDER
from backend.api.export import render_html, render_json
from backend.ingestion.discovery import PathValidationError
from backend.pipeline import run_scan
from backend.schemas.contracts import ScanReport, ScanRequest, Severity
from backend.storage.database import Database, default_db_path

app = typer.Typer(
    add_completion=False,
    help="CodeGuard AI - local-first, explainable Python security intelligence.",
    no_args_is_help=True,
)
console = Console()

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on #b91c1c",
    Severity.HIGH: "bold white on #c2410c",
    Severity.MEDIUM: "bold black on #facc15",
    Severity.LOW: "bold white on #1d4ed8",
    Severity.INFO: "white on #334155",
}
FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "info", "never")


def _get_db() -> Database:
    return Database(default_db_path())


def _render_table(report: ScanReport) -> None:
    metrics = report.metrics
    counts = {severity.value: 0 for severity in Severity}
    for finding in report.findings:
        counts[finding.severity.value] += 1

    summary = Table.grid(padding=(0, 2))
    summary.add_column(justify="left")
    summary.add_column(justify="right")
    summary.add_row("Target", report.target_path)
    summary.add_row("Scan id", report.scan_id)
    summary.add_row("Status", report.status)
    summary.add_row("Duration", f"{metrics.duration_seconds:.2f}s")
    summary.add_row("Peak RSS", f"{metrics.peak_rss_mb:.1f} MB")
    summary.add_row("Files / LOC", f"{metrics.files_scanned} / {metrics.lines_scanned}")
    summary.add_row("AI requests", str(metrics.ai_requests_made))
    summary.add_row("Scanners", ", ".join(metrics.scanners_used) or "none")
    console.print(Panel(summary, title="CodeGuard AI scan", border_style="cyan"))

    verdict = Text()
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        verdict.append(f" {counts[severity.value]} {severity.value} ", style=SEVERITY_STYLE[severity])
        verdict.append("  ")
    console.print(verdict)
    console.print()

    if not report.findings:
        console.print("[green]No findings. Deterministic scanners reported nothing.[/green]")
        return

    table = Table(show_header=True, header_style="bold", expand=False, row_styles=["", "dim"])
    table.add_column("Severity", width=9)
    table.add_column("Conf", width=6)
    table.add_column("Source", width=10)
    table.add_column("Finding", overflow="fold", ratio=1)
    table.add_column("CWE", width=9)

    for finding in report.findings:
        cell = Text(finding.title)
        cell.append(f"\n{finding.evidence.file_path}:{finding.evidence.start_line}", style="dim")
        table.add_row(
            Text(finding.severity.value.upper(), style=SEVERITY_STYLE[finding.severity]),
            finding.confidence.value,
            finding.source.value,
            cell,
            finding.evidence.cwe_id or "-",
        )
    console.print(table)


def _fail_threshold_hit(report: ScanReport, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = SEVERITY_ORDER[Severity(fail_on)]
    return any(SEVERITY_ORDER[finding.severity] >= threshold for finding in report.findings)


@app.command()
def scan(
    path: str = typer.Argument(..., help="Local repository or directory to scan."),
    enable_ai: bool = typer.Option(False, "--enable-ai", help="Enable optional AI investigation."),
    online: bool = typer.Option(False, "--online", help="Allow network access (AI, advisory DB)."),
    output_format: str = typer.Option("table", "--format", "-f", help="table | json"),
    fail_on: str = typer.Option("high", "--fail-on", help=f"Exit non-zero at or above: {', '.join(FAIL_ON_CHOICES)}"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the report to a file."),
) -> None:
    """Scan a local path with the deterministic engine."""
    if fail_on not in FAIL_ON_CHOICES:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(FAIL_ON_CHOICES)}")
    if output_format not in ("table", "json"):
        raise typer.BadParameter("--format must be table or json")

    request = ScanRequest(
        target_path=path,
        offline_only=not online,
        enable_ai=enable_ai and online,
        external_ai_consent=False,
    )
    try:
        outcome = run_scan(request, _get_db())
    except PathValidationError as exc:
        console.print(f"[red]invalid target:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    report = outcome.report
    if output_format == "json":
        payload = report.model_dump_json(indent=2)
        if output:
            output.write_text(payload, encoding="utf-8")
            console.print(f"wrote {output}")
        else:
            console.print_json(payload)
    else:
        _render_table(report)
        for diagnostic in outcome.diagnostics:
            label = diagnostic.get("scanner") or diagnostic.get("stage")
            status = diagnostic.get("status", "info")
            detail = diagnostic.get("detail", "")
            console.print(f"[dim]{label}: {status} - {detail}[/dim]")
        if output:
            output.write_text(render_json(report), encoding="utf-8")
            console.print(f"\nwrote {output}")

    if _fail_threshold_hit(report, fail_on):
        console.print(f"[red]failing build:[/red] findings at or above '{fail_on}'")
        raise typer.Exit(code=1)


@app.command()
def history(limit: int = typer.Option(20, "--limit", "-n", help="How many scans to show.")) -> None:
    """Show previous scans stored in SQLite."""
    db = _get_db()
    rows = db.list_scans(limit=limit)
    if not rows:
        console.print("[yellow]No scans yet. Run `codeguard scan <path>`.[/yellow]")
        return

    table = Table(show_header=True, header_style="bold", expand=True)
    table.add_column("Scan id", width=10)
    table.add_column("When", width=20)
    table.add_column("Target", overflow="fold")
    table.add_column("Findings", justify="right", width=9)
    table.add_column("C/H", justify="right", width=7)
    table.add_column("Duration", justify="right", width=9)

    for row in rows:
        table.add_row(
            row.scan_id[:8],
            row.created_at.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            row.target_path,
            str(row.total_findings),
            f"{row.critical}/{row.high}",
            f"{row.duration_seconds:.2f}s",
        )
    console.print(table)


@app.command()
def report(
    scan_id: str = typer.Argument(..., help="Scan id (or its 8 character prefix)."),
    output_format: str = typer.Option("html", "--format", "-f", help="html | json"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Destination file."),
) -> None:
    """Export a stored scan as HTML or JSON."""
    if output_format not in ("html", "json"):
        raise typer.BadParameter("--format must be html or json")

    db = _get_db()
    report_obj = db.get_report(scan_id)
    if report_obj is None:
        for summary in db.list_scans(limit=200):
            if summary.scan_id.startswith(scan_id):
                report_obj = db.get_report(summary.scan_id)
                break
    if report_obj is None:
        console.print(f"[red]scan not found:[/red] {scan_id}")
        raise typer.Exit(code=2)

    content = render_html(report_obj) if output_format == "html" else render_json(report_obj)
    destination = output or Path(f"codeguard-{report_obj.scan_id[:8]}.{output_format}")
    destination.write_text(content, encoding="utf-8")
    console.print(f"wrote [bold]{destination}[/bold] ({len(report_obj.findings)} findings)")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload", help="Auto-reload on code changes (development)."),
) -> None:
    """Run the FastAPI backend (and the built dashboard, if present)."""
    import uvicorn

    console.print(f"CodeGuard AI API on [bold]http://{host}:{port}[/bold] (db={default_db_path()})")
    uvicorn.run("backend.api.main:app", host=host, port=port, reload=reload, log_level="info")


@app.command()
def health() -> None:
    """Print scanner availability as JSON."""
    from backend.pipeline import scanner_health

    console.print_json(json.dumps(scanner_health(), indent=2))


@app.command()
def verify(
    path: str = typer.Argument(".", help="Repository to verify."),
    output_format: str = typer.Option("table", "--format", "-f", help="table | json"),
) -> None:
    """Check every import against the repository's own AST symbol index."""
    from backend.verifier.symbol_verifier import verify_repository

    try:
        report = verify_repository(Path(path))
    except PathValidationError as exc:
        console.print(f"[red]invalid target:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == "json":
        # Plain stdout: this path is meant to be piped into jq, not read by a human.
        print(report.model_dump_json(indent=2))
        return

    summary = Table.grid(padding=(0, 2))
    summary.add_column(justify="left")
    summary.add_column(justify="right")
    summary.add_row("Target", report.root)
    summary.add_row("Files verified", str(report.files_verified))
    summary.add_row("Duration", f"{report.duration_ms:.1f} ms")
    summary.add_row("Findings", str(len(report.findings)))
    console.print(Panel(summary, title="CodeGuard Verify", border_style="cyan"))

    if not report.findings:
        console.print("[green]Every import resolves to real code.[/green]")
        return

    table = Table(show_header=True, header_style="bold", expand=False, row_styles=["", "dim"])
    table.add_column("Severity", width=9)
    table.add_column("Rule", width=14)
    table.add_column("Finding", overflow="fold", ratio=1)
    for finding in report.findings:
        cell = Text(finding.title)
        cell.append(f"\n{finding.evidence.file_path}:{finding.evidence.start_line}", style="dim")
        table.add_row(
            Text(finding.severity.value.upper(), style=SEVERITY_STYLE[finding.severity]), cell
        )
    console.print(table)


@app.command("hook")
def hook(
    point: str = typer.Argument(..., help="pre-tool | post-tool"),
    agent: str = typer.Option("antigravity", "--agent", help="antigravity | claude-code | codex"),
    root: Optional[Path] = typer.Option(None, "--root", help="Guarded repository (default: cwd)."),
) -> None:
    """Coding-agent hook: read the tool payload from stdin, print a verdict.

    Exit codes follow the agent-hook convention: 0 lets the call continue,
    2 blocks it. The JSON verdict is always printed so the agent can show why.
    """
    from backend.guardian.engine import GuardianEngine, dumps
    from backend.schemas.contracts import GuardianHookRequest

    if point not in ("pre-tool", "post-tool"):
        raise typer.BadParameter("hook must be pre-tool or post-tool")
    if agent not in ("antigravity", "claude-code", "codex"):
        raise typer.BadParameter("--agent must be antigravity, claude-code or codex")

    # Some shells (and a few agent runtimes) prepend a UTF-8 BOM; strip it rather
    # than failing closed on a byte that carries no meaning in JSON.
    raw = sys.stdin.read().lstrip("\ufeff")
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        # Fail closed: an unparseable hook payload must not be silently allowed.
        print(json.dumps({"codeguard": {"decision": "block", "reason": f"invalid hook JSON: {exc}"}}))
        raise typer.Exit(code=2) from exc
    if not isinstance(payload, dict):
        print(json.dumps({"codeguard": {"decision": "block", "reason": "hook payload must be an object"}}))
        raise typer.Exit(code=2)

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input") or payload.get("toolInput") or payload.get("arguments") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}

    request = GuardianHookRequest(
        agent=agent,  # type: ignore[arg-type]
        hook="pre_tool" if point == "pre-tool" else "post_tool",
        tool_name=tool_name,
        tool_input=tool_input,
        target_path=str(root) if root else payload.get("target_path"),
        session_id=payload.get("session_id") or payload.get("sessionId"),
    )
    db = _get_db()
    response = GuardianEngine(root=root or Path.cwd(), db=db).handle(request)
    print(dumps(response))
    if response.decision.decision == "block":
        raise typer.Exit(code=2)


@app.command()
def init(
    path: Path = typer.Argument(Path('.'), help='Workspace directory to initialize.'),
    agent: str = typer.Option('all', '--agent', help='all | codex | claude-code | antigravity'),
    force: bool = typer.Option(False, '--force', help='Overwrite existing .codeguard.yaml policy.'),
) -> None:
    '''Initialize team guardrail policy (.codeguard.yaml) and coding-agent hooks.'''
    target = path.resolve()
    target.mkdir(parents=True, exist_ok=True)
    policy_file = target / '.codeguard.yaml'

    if policy_file.exists() and not force:
        console.print(f'[yellow]Policy already exists:[/yellow] {policy_file} (use --force to overwrite)')
    else:
        policy_template = (
            '# CodeGuard AI - Team Governance & Guardrail Policy\n'
            'version: 1\n'
            f'project:\n  name: {target.name}\n  mode: enforce\n\n'
            'guardrails:\n'
            '  block_severities:\n    - critical\n'
            '  warn_severities:\n    - high\n'
            '  require_human_approval_for_patches: true\n'
            '  redact_secrets_in_logs: true\n\n'
            'verification:\n'
            '  block_unverified_packages: true\n'
            '  block_hallucinated_symbols: true\n'
            '  allowed_internal_packages: []\n'
        )
        policy_file.write_text(policy_template, encoding='utf-8')
        console.print(f'[green]Created team policy:[/green] {policy_file}')

    agents = ['codex', 'claude-code', 'antigravity'] if agent == 'all' else [agent]
    table = Table(title='CodeGuard Agent Guardrails Ready', show_header=True, header_style='bold cyan')
    table.add_column('Agent')
    table.add_column('PreToolUse Hook')
    table.add_column('PostToolUse Hook')
    for ag in agents:
        table.add_row(
            ag,
            f'codeguard hook pre-tool --agent {ag}',
            f'codeguard hook post-tool --agent {ag}',
        )
    console.print(table)
    console.print('[dim]Next: run codeguard scan . or codeguard serve to open the Guardian Console.[/dim]')


if __name__ == "__main__":  # pragma: no cover
    sys.exit(app())
