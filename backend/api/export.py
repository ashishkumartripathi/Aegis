"""Report rendering.

Every dynamic value in the HTML report is escaped with :func:`html.escape`, so a
file path, snippet or model string containing ``<script>`` can never execute in
the browser that opens the report.
"""

from __future__ import annotations

import html
import json
from datetime import datetime

from backend.intelligence.evidence import cwe_info
from backend.schemas.contracts import ScanReport, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "#b91c1c",
    Severity.HIGH: "#c2410c",
    Severity.MEDIUM: "#a16207",
    Severity.LOW: "#1d4ed8",
    Severity.INFO: "#475569",
}


def render_json(report: ScanReport) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)


def _badge(text: str, color: str) -> str:
    return (
        f'<span class="badge" style="background:{color};color:#fff">{html.escape(text)}</span>'
    )


def render_html(report: ScanReport) -> str:
    metrics = report.metrics
    counts = {severity: 0 for severity in Severity}
    for finding in report.findings:
        counts[finding.severity] += 1

    rows: list[str] = []
    for finding in report.findings:
        evidence = finding.evidence
        cwe = cwe_info(evidence.cwe_id)
        ai_block = ""
        if finding.ai_investigation.status != "not_requested":
            ai_block = (
                f'<div class="ai"><strong>AI ({html.escape(finding.ai_investigation.status)}'
                f'{" , verified" if finding.ai_investigation.validated_against_evidence else ""})</strong>'
                f"<pre>{html.escape(finding.ai_investigation.risk_analysis or '')}</pre></div>"
            )
        rows.append(
            f"""
            <section class="finding">
              <header>
                {_badge(finding.severity.value.upper(), SEVERITY_COLORS[finding.severity])}
                <span class="conf">{html.escape(finding.confidence.value)} confidence</span>
                <span class="src">{html.escape(finding.source.value)}</span>
                <h3>{html.escape(finding.title)}</h3>
              </header>
              <p class="loc">{html.escape(evidence.file_path)}:{evidence.start_line}-{evidence.end_line}
                 &middot; {html.escape(cwe.id)} {html.escape(cwe.name)}</p>
              <pre class="code">{html.escape(evidence.code_snippet)}</pre>
              <h4>Why it matters</h4><p>{html.escape(finding.why_it_matters)}</p>
              <h4>Remediation</h4><p class="pre">{html.escape(finding.deterministic_remediation)}</p>
              <h4>Detected by</h4><p class="loc">{html.escape(finding.description)}</p>
              {ai_block}
            </section>
            """
        )

    summary_cells = "".join(
        f'<div class="metric"><span>{severity.value}</span><strong>{counts[severity]}</strong></div>'
        for severity in (
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        )
    )
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CodeGuard AI report - {html.escape(report.scan_id[:8])}</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin:0; padding:32px; background:#0b1120; color:#e2e8f0;
         font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; line-height:1.5; }}
  h1 {{ margin:0 0 4px; font-size:24px; letter-spacing:-0.02em; }}
  .muted {{ color:#94a3b8; font-size:13px; }}
  .metrics {{ display:flex; flex-wrap:wrap; gap:12px; margin:24px 0; }}
  .metric {{ background:#111c31; border:1px solid #1f2c46; border-radius:10px; padding:12px 16px; min-width:96px; }}
  .metric span {{ display:block; font-size:11px; text-transform:uppercase; color:#94a3b8; letter-spacing:0.08em; }}
  .metric strong {{ font-size:22px; }}
  .finding {{ background:#0f1a2d; border:1px solid #1f2c46; border-radius:12px; padding:18px 20px; margin-bottom:16px; }}
  .finding header {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .finding h3 {{ margin:6px 0 0; font-size:16px; width:100%; }}
  .badge {{ font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; letter-spacing:0.04em; }}
  .conf, .src {{ font-size:11px; color:#94a3b8; text-transform:uppercase; letter-spacing:0.06em; }}
  .loc {{ color:#94a3b8; font-size:12px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
  pre.code {{ background:#060c17; border:1px solid #1f2c46; border-radius:8px; padding:12px;
              overflow-x:auto; font-size:12px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
  pre {{ white-space:pre-wrap; }}
  h4 {{ margin:16px 0 4px; font-size:12px; text-transform:uppercase; letter-spacing:0.08em; color:#94a3b8; }}
  .pre {{ white-space:pre-wrap; }}
  .ai {{ margin-top:16px; border-top:1px dashed #1f2c46; padding-top:12px; }}
  footer {{ margin-top:32px; color:#64748b; font-size:12px; }}
</style>
</head>
<body>
  <h1>CodeGuard AI security report</h1>
  <p class="muted">
    target <strong>{html.escape(report.target_path)}</strong> &middot; scan {html.escape(report.scan_id)} &middot;
    status {html.escape(report.status)} &middot; generated {generated}
  </p>
  <div class="metrics">
    <div class="metric"><span>findings</span><strong>{len(report.findings)}</strong></div>
    {summary_cells}
    <div class="metric"><span>duration</span><strong>{metrics.duration_seconds:.2f}s</strong></div>
    <div class="metric"><span>peak rss</span><strong>{metrics.peak_rss_mb:.0f}MB</strong></div>
    <div class="metric"><span>files</span><strong>{metrics.files_scanned}</strong></div>
    <div class="metric"><span>loc</span><strong>{metrics.lines_scanned}</strong></div>
    <div class="metric"><span>ai calls</span><strong>{metrics.ai_requests_made}</strong></div>
  </div>
  {''.join(rows) if rows else '<p class="muted">No findings were reported for this scan.</p>'}
  <footer>
    Deterministic scanners: {html.escape(', '.join(metrics.scanners_used) or 'none')}.
    Severity is independent of confidence. AI output, when present, is advisory and never authoritative.
  </footer>
</body>
</html>
"""
