from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .detect.engine import Alert
from .mapping.mitre import TECHNIQUE_NAMES, techniques

TEMPLATE = """# AuthGuard Alert {alert_id}

| Field | Value |
|---|---|
| Time (UTC) | {ts} |
| User | `{user}` |
| Source IP | `{src_ip}` |
| Risk score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Findings

{findings}

## Recommended triage

1. Confirm with the user whether the activity was theirs.
2. Check whether the source IP appears in threat intel.
3. Review subsequent actions from the same session.
4. If confirmed, force credential reset and revoke sessions.

## Suppressed duplicates

{suppressed}
"""

_SEV_COLOR = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#94a3b8",
}


def render(alert: Alert) -> str:
    findings = "\n".join(
        f"- **{f.type.value}** (weight {f.weight or '-'}) — {f.reason}\n"
        f"  - evidence: `{f.evidence}`"
        for f in alert.findings
    )
    return TEMPLATE.format(
        alert_id=alert.id,
        ts=alert.ts.isoformat(),
        user=alert.user,
        src_ip=alert.src_ip,
        score=alert.score,
        severity=alert.severity.value,
        techniques=", ".join(techniques([f.type for f in alert.findings])),
        findings=findings,
        suppressed=", ".join(alert.suppressed) or "none",
    )


def render_html_dashboard(alerts: list[Alert]) -> str:
    sev_counts = Counter(a.severity.value for a in alerts)
    all_techniques = Counter(
        t for a in alerts for t in techniques([f.type for f in a.findings])
    )
    finding_counts = Counter(f.type.value for a in alerts for f in a.findings)

    tech_badges = "".join(
        f'<span class="pill">{html.escape(t)} — {html.escape(TECHNIQUE_NAMES.get(t, ""))} '
        f"({count})</span>"
        for t, count in sorted(all_techniques.items())
    ) or '<span class="muted">No ATT&amp;CK techniques triggered</span>'

    finding_rows = "".join(
        f"<tr><td><code>{html.escape(ft)}</code></td><td>{cnt}</td></tr>"
        for ft, cnt in finding_counts.most_common()
    ) or '<tr><td colspan="2" class="muted">No findings</td></tr>'

    cards = []
    for a in sorted(alerts, key=lambda x: (-x.score, x.ts)):
        sev = a.severity.value
        color = _SEV_COLOR.get(sev, "#94a3b8")
        techs = ", ".join(techniques([f.type for f in a.findings]))
        items = "".join(
            f"<li><strong>{html.escape(f.type.value)}</strong> — {html.escape(f.reason)} "
            f"<code>{html.escape(json.dumps(f.evidence))}</code></li>"
            for f in a.findings
        )
        cards.append(
            f'<div class="card alert-card" data-severity="{html.escape(sev)}">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"{html.escape(sev.upper())} ({a.score}/100)</span>"
            f"<code>{html.escape(a.user)}</code> @ <code>{html.escape(a.src_ip)}</code>"
            f'<span class="muted">{html.escape(a.ts.isoformat())}</span>'
            f"</div>"
            f'<div class="meta">ATT&amp;CK: <code>{html.escape(techs)}</code> | '
            f"Alert ID: <code>{html.escape(a.id[:8])}</code></div>"
            f"<ul>{items}</ul>"
            f"</div>"
        )

    cards_html = "".join(cards) or '<div class="card muted">No alerts generated.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AuthGuard SOC Dashboard</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px;
  }}
  h1, h2 {{ margin: 0 0 12px; }}
  .subtitle {{ color: #94a3b8; margin-bottom: 24px; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px; margin-bottom: 24px;
  }}
  .kpi {{
    background: #1e293b; border: 1px solid #334155;
    border-radius: 10px; padding: 16px;
  }}
  .kpi .num {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  .card {{
    background: #1e293b; border: 1px solid #334155;
    border-radius: 10px; padding: 16px; margin-bottom: 14px;
  }}
  .card-head {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px;
  }}
  .badge {{
    color: #0b1120; font-weight: 700; padding: 3px 8px;
    border-radius: 6px; font-size: 12px;
  }}
  .pill {{
    display: inline-block; background: #0f172a; border: 1px solid #38bdf8;
    color: #7dd3fc; padding: 4px 10px; border-radius: 999px;
    font-size: 12px; margin: 4px 6px 4px 0;
  }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 8px; }}
  .muted {{ color: #94a3b8; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #334155; }}
  .filters {{ margin-bottom: 16px; display: flex; gap: 8px; flex-wrap: wrap; }}
  button {{
    background: #1e293b; color: #e2e8f0; border: 1px solid #475569;
    border-radius: 6px; padding: 6px 12px; cursor: pointer;
  }}
  button.active {{ background: #0284c7; border-color: #38bdf8; }}
</style>
</head>
<body>
  <h1>AuthGuard — Authentication Anomaly Detection Dashboard</h1>
  <div class="subtitle">
    Behavioral baselining, impossible-travel, credential stuffing &amp; MITRE ATT&amp;CK triage
  </div>

  <div class="grid">
    <div class="kpi"><div class="muted">Total Alerts</div>
      <div class="num">{len(alerts)}</div></div>
    <div class="kpi"><div class="muted">Critical</div>
      <div class="num" style="color:#ef4444">{sev_counts.get("critical", 0)}</div></div>
    <div class="kpi"><div class="muted">High</div>
      <div class="num" style="color:#f97316">{sev_counts.get("high", 0)}</div></div>
    <div class="kpi"><div class="muted">Medium</div>
      <div class="num" style="color:#eab308">{sev_counts.get("medium", 0)}</div></div>
    <div class="kpi"><div class="muted">Low</div>
      <div class="num" style="color:#38bdf8">{sev_counts.get("low", 0)}</div></div>
  </div>

  <div class="card">
    <h2>MITRE ATT&amp;CK Coverage</h2>
    <div>{tech_badges}</div>
  </div>

  <div class="card">
    <h2>Findings Breakdown</h2>
    <table><thead><tr><th>Detector</th><th>Count</th></tr></thead><tbody>{finding_rows}</tbody></table>
  </div>

  <h2>Prioritized Investigation Queue</h2>
  <div class="filters">
    <button class="active" onclick="filterSev('all', this)">All</button>
    <button onclick="filterSev('critical', this)">Critical</button>
    <button onclick="filterSev('high', this)">High</button>
    <button onclick="filterSev('medium', this)">Medium</button>
    <button onclick="filterSev('low', this)">Low</button>
  </div>
  <div id="alerts">{cards_html}</div>

<script>
function filterSev(sev, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.alert-card').forEach(el => {{
    el.style.display = (sev === 'all' || el.dataset.severity === sev) ? 'block' : 'none';
  }});
}}
</script>
</body>
</html>
"""


def write_reports(alerts: list[Alert], directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for alert in alerts:
        path = directory / f"{alert.severity.value}-{alert.id[:8]}.md"
        path.write_text(render(alert), encoding="utf-8")
        paths.append(path)

    json_path = directory / "alerts.json"
    json_payload = [
        {**a.to_dict(), "techniques": techniques([f.type for f in a.findings])}
        for a in alerts
    ]
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")
    paths.append(json_path)

    html_path = directory / "authguard_dashboard.html"
    html_path.write_text(render_html_dashboard(alerts), encoding="utf-8")
    paths.append(html_path)
    return paths
