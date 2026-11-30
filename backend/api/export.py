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
    Severity.CRITICAL: "#DC2626",
    Severity.HIGH: "#F58220",
    Severity.MEDIUM: "#B45309",
    Severity.LOW: "#2B95D6",
    Severity.INFO: "#64748B",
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
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 40px max(32px, calc((100vw - 1080px) / 2)) 48px;
    background-color: #F8FAFC;
    color: #0F172A;
    font-family: Inter, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
    background-image:
      radial-gradient(900px 420px at 0% 0%, rgba(245, 130, 32, 0.10), transparent 70%),
      radial-gradient(900px 420px at 100% 0%, rgba(43, 149, 214, 0.10), transparent 70%),
      linear-gradient(to right, rgba(11, 37, 89, 0.05) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(11, 37, 89, 0.05) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 24px 24px, 24px 24px;
    background-repeat: no-repeat, no-repeat, repeat, repeat;
    background-attachment: fixed;
  }}
  body::before {{
    content: "";
    position: fixed;
    inset: 0 0 auto 0;
    height: 4px;
    background: linear-gradient(90deg, #F58220 0%, #0B2559 52%, #2B95D6 100%);
  }}
  h1 {{ margin: 0 0 4px; font-size: 24px; font-weight: 800; letter-spacing: -0.02em; color: #0B2559; }}
  h1 .mark {{
    display: inline-block;
    width: 12px;
    height: 12px;
    margin-right: 9px;
    border-radius: 3px;
    background: linear-gradient(135deg, #F58220 0%, #EA580C 100%);
  }}
  .muted {{ color: #64748B; font-size: 13px; }}
  .muted strong {{ color: #0B2559; }}
  .metrics {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 24px 0; }}
  .metric {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 3px solid #0B2559;
    border-radius: 12px;
    padding: 12px 16px;
    min-width: 104px;
    box-shadow: 0 4px 16px -2px rgba(11, 37, 89, 0.06);
  }}
  .metric span {{ display: block; font-size: 10px; font-weight: 700; text-transform: uppercase; color: #64748B; letter-spacing: 0.12em; }}
  .metric strong {{ font-size: 22px; color: #0B2559; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
  .finding {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 16px;
    box-shadow: 0 4px 16px -2px rgba(11, 37, 89, 0.06);
  }}
  .finding header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .finding h3 {{ margin: 6px 0 0; font-size: 16px; width: 100%; color: #0B2559; font-weight: 700; }}
  .badge {{ font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 999px; letter-spacing: 0.06em; text-transform: uppercase; }}
  .conf, .src {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; font-weight: 600; }}
  .conf {{ color: #475569; }}
  .src {{ color: #0369A1; }}
  .loc {{ color: #64748B; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
  pre.code {{
    background: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-left: 3px solid #F58220;
    border-radius: 8px;
    padding: 12px;
    overflow-x: auto;
    color: #0F172A;
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  }}
  pre {{ white-space: pre-wrap; }}
  h4 {{ margin: 18px 0 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.12em; color: #0B2559; }}
  .pre {{ white-space: pre-wrap; }}
  .ai {{ margin-top: 16px; border-top: 1px dashed #CBD5E1; padding-top: 12px; }}
  .ai strong {{ color: #0B2559; }}
  footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid #CBD5E1; color: #64748B; font-size: 12px; }}
</style>
</head>
<body>
  <h1><span class="mark"></span>CodeGuard AI security report</h1>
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
