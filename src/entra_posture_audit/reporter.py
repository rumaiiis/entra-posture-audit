"""HTML and JSON report generators."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from entra_posture_audit.charts import compliance_grid, donut_chart, posture_gauge, severity_bars
from entra_posture_audit.models import AuditReport

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#ff4444",
    "high": "#ff8c00",
    "medium": "#ffd700",
    "low": "#4fc3f7",
    "info": "#90a4ae",
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Entra ID Posture Audit Report</title>
<style>
:root {{
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; padding: 2rem; }}
.container {{ max-width: 1200px; margin: 0 auto; }}
h1 {{ font-size: 1.8rem; margin-bottom: 0.5rem; }}
h2 {{ font-size: 1.3rem; margin: 2rem 0 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); }}
h3 {{ font-size: 1.1rem; margin: 1rem 0 0.5rem; }}
.meta {{ color: var(--text-muted); margin-bottom: 2rem; }}
.summary {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 1.5rem 0; }}
.summary-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.5rem; min-width: 120px; text-align: center; }}
.summary-card .count {{ font-size: 2rem; font-weight: 700; }}
.summary-card .label {{ color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; }}
.finding {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1.2rem; margin: 1rem 0; }}
.finding-header {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.75rem; }}
.badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; color: #000; }}
.finding-title {{ font-weight: 600; }}
.finding-id {{ color: var(--text-muted); font-size: 0.85rem; }}
.field {{ margin: 0.5rem 0; }}
.field-label {{ color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.field-value {{ margin-top: 0.2rem; }}
.compliance {{ display: flex; gap: 0.5rem; flex-wrap: wrap; margin-top: 0.5rem; }}
.compliance-tag {{ background: #1f2937; border: 1px solid var(--border); border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; color: var(--text-muted); }}
.check-section {{ margin: 1.5rem 0; }}
.passed {{ color: #3fb950; }}
.failed {{ color: #ff4444; }}
table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
th, td {{ padding: 0.6rem; text-align: left; border-bottom: 1px solid var(--border); }}
th {{ color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; }}
</style>
</head>
<body>
<div class="container">
<h1>Entra ID Posture Audit Report</h1>
<div class="meta">
<p>Tenant: {tenant_name} ({tenant_id})</p>
<p>Domains: {domains}</p>
<p>Generated: {timestamp}</p>
</div>

<h2>Summary</h2>
<div class="summary">
{summary_cards}
</div>

<div style="display:flex;gap:2rem;flex-wrap:wrap;margin:2rem 0;align-items:flex-start">
<div style="text-align:center">
<h3 style="margin-bottom:0.5rem;font-size:0.9rem;color:var(--text-muted)">Security Posture</h3>
{posture_gauge_svg}
</div>
<div style="text-align:center">
<h3 style="margin-bottom:0.5rem;font-size:0.9rem;color:var(--text-muted)">Check Pass Rate</h3>
{pass_rate_donut}
</div>
<div>
<h3 style="margin-bottom:0.5rem;font-size:0.9rem;color:var(--text-muted)">Findings by Severity</h3>
{severity_chart}
</div>
</div>

<h3 style="margin:1.5rem 0 0.5rem;font-size:0.9rem;color:var(--text-muted)">Compliance Framework Coverage</h3>
{compliance_svg}

<table>
<tr><th>Check Area</th><th>Status</th><th>Findings</th></tr>
{check_table_rows}
</table>

<h2>Findings</h2>
{findings_html}

</div>
</body>
</html>"""


def _severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity.lower(), "#666")
    return f'<span class="badge" style="background:{color}">{severity.upper()}</span>'


def _compliance_tags(finding: Any) -> str:
    tags = []
    if finding.cis_benchmark:
        tags.append(f'<span class="compliance-tag">{finding.cis_benchmark}</span>')
    if finding.iso_27001:
        tags.append(f'<span class="compliance-tag">ISO {finding.iso_27001}</span>')
    if finding.nist_csf:
        tags.append(f'<span class="compliance-tag">NIST {finding.nist_csf}</span>')
    if tags:
        return f'<div class="compliance">{" ".join(tags)}</div>'
    return ""


def generate_html(report: AuditReport) -> str:
    """Generate HTML audit report."""
    summary_cards = ""
    for sev in ("critical", "high", "medium", "low", "info"):
        count = report.summary.get(sev, 0)
        color = SEVERITY_COLORS.get(sev, "#666")
        summary_cards += (
            f'<div class="summary-card">'
            f'<div class="count" style="color:{color}">{count}</div>'
            f'<div class="label">{sev}</div>'
            f'</div>\n'
        )

    check_rows = ""
    for cr in report.check_results:
        status_class = "passed" if cr.passed else "failed"
        status_text = "PASS" if cr.passed else "FAIL"
        check_rows += (
            f'<tr><td>{cr.check_name}</td>'
            f'<td class="{status_class}">{status_text}</td>'
            f'<td>{len(cr.findings)}</td></tr>\n'
        )

    all_findings = []
    for cr in report.check_results:
        all_findings.extend(cr.findings)
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity.lower(), 99))

    findings_html = ""
    for f in all_findings:
        compliance = _compliance_tags(f)
        findings_html += f"""
<div class="finding">
  <div class="finding-header">
    {_severity_badge(f.severity)}
    <span class="finding-title">{_escape(f.title)}</span>
    <span class="finding-id">{f.check_id}</span>
  </div>
  <div class="field"><div class="field-label">Description</div><div class="field-value">{_escape(f.description)}</div></div>
  <div class="field"><div class="field-label">Evidence</div><div class="field-value">{_escape(f.evidence)}</div></div>
  <div class="field"><div class="field-label">Remediation</div><div class="field-value">{_escape(f.remediation)}</div></div>
  {compliance}
</div>
"""

    domains = ", ".join(report.tenant.verified_domains) if report.tenant.verified_domains else "N/A"

    total_findings = sum(report.summary.values())
    total_checks = len(report.check_results)
    passed_checks = sum(1 for cr in report.check_results if cr.passed)
    failed_checks = total_checks - passed_checks

    posture_score = 100
    if total_checks > 0:
        posture_score = round(passed_checks / total_checks * 100)
    if report.summary.get("critical", 0) > 0:
        posture_score = max(0, posture_score - 20)
    if report.summary.get("high", 0) > 2:
        posture_score = max(0, posture_score - 10)

    posture_svg = posture_gauge(posture_score)
    donut_svg = donut_chart([
        ("Passed", passed_checks, "#00ff88"),
        ("Failed", failed_checks, "#e74c3c"),
    ])
    sev_svg = severity_bars(report.summary)
    comp_svg = compliance_grid(all_findings)

    return HTML_TEMPLATE.format(
        tenant_name=_escape(report.tenant.display_name),
        tenant_id=report.tenant.tenant_id,
        domains=_escape(domains),
        timestamp=report.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
        summary_cards=summary_cards,
        check_table_rows=check_rows,
        findings_html=findings_html,
        posture_gauge_svg=posture_svg,
        pass_rate_donut=donut_svg,
        severity_chart=sev_svg,
        compliance_svg=comp_svg,
    )


def generate_json(report: AuditReport) -> str:
    """Generate JSON audit report."""
    data = asdict(report)
    data["timestamp"] = report.timestamp.isoformat()
    return json.dumps(data, indent=2, default=str)


def write_reports(
    report: AuditReport,
    output_dir: str,
    formats: list[str],
) -> list[str]:
    """Write report files and return list of created paths."""
    os.makedirs(output_dir, exist_ok=True)
    created: list[str] = []

    if "html" in formats:
        path = os.path.join(output_dir, "entra-posture-report.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(generate_html(report))
        created.append(path)

    if "json" in formats:
        path = os.path.join(output_dir, "entra-posture-report.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(generate_json(report))
        created.append(path)

    return created


def _escape(text: str) -> str:
    """Escape HTML special characters."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
