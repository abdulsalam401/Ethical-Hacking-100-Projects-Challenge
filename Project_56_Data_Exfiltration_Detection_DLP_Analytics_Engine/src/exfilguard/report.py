from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .correlate.engine import Incident
from .detect.engine import Alert
from .mapping.mitre import TECHNIQUE_NAMES, techniques

ALERT_TEMPLATE = """# ExfilGuard Alert {alert_id}

| Field | Value |
|---|---|
| Time (UTC) | {ts} |
| User | `{user}` |
| Host | `{host}` |
| Source Type | `{source_type}` |
| Destination / Device | `{destination}` |
| Estimated Volume | **{volume_human}** (`{estimated_bytes:,}` bytes) |
| Risk Score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Analyst Assessment

- **Staging / Collection Detected?**: {staging_answer}
- **Unusual Volume / Sensitive Movement?**: {volume_answer}
- **Evidence**: {findings}

## Recommended Investigation Steps

1. Interview `{user}` and verify business justification for the transfer to `{destination}`.
2. Inspect DLP classification tags and file contents on `{host}` prior to `{ts}`.
3. If unauthorized, block `{destination}` at the secure web gateway and revoke active sessions.
4. Preserve proxy logs, archive artifacts, and USB device history for forensic triage.

## Suppressed Duplicates

{suppressed}
"""

INCIDENT_TEMPLATE = """# ExfilGuard Correlated Incident {incident_id}

| Field | Value |
|---|---|
| Window (UTC) | {start_time} → {end_time} |
| User | `{user}` |
| Host | `{host}` |
| Stages Observed | `{stages}` |
| Destinations | `{destinations}` |
| Estimated Exfiltrated Volume | **{volume_human}** (`{estimated_bytes:,}` bytes) |
| Risk Score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Executive Explanation

{explanation}

## Correlated Activity Timeline

{timeline}

## Recommended Containment & Investigation

1. Immediately isolate `{host}` or suspend `{user}` credentials if unauthorized.
2. Block destination(s) `{destinations}` at proxy/firewall and revoke cloud OAuth tokens.
3. Recover staged archives from temporary directories and check for additional copies.
4. Notify Privacy/DLP governance if restricted or PII-tagged records were transferred.
"""

_SEV_COLOR = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#94a3b8",
}


def _fmt_bytes(num: int) -> str:
    if num >= 1_048_576:
        return f"{num / 1_048_576:.2f} MB"
    if num >= 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num} B"


def render_alert(alert: Alert) -> str:
    ftypes = [f.type for f in alert.findings]
    findings = "\n".join(
        f"- **{f.type.value}** — {f.reason}\n  - evidence: `{f.evidence}`"
        for f in alert.findings
    )
    dest = alert.event.dest_domain or (
        f"usb:{alert.event.device_id}"
        if alert.event.device_id
        else (alert.event.file_path or "local")
    )
    staging_yes = any(
        t.value in {"bulk_collection", "data_staging", "archive_preparation"} for t in ftypes
    )
    vol_yes = any(
        t.value
        in {
            "unusual_outbound_transfer",
            "sensitive_data_movement",
            "cloud_storage_misuse",
            "removable_media_copy",
        }
        for t in ftypes
    )
    return ALERT_TEMPLATE.format(
        alert_id=alert.id,
        ts=alert.ts.isoformat(),
        user=alert.user,
        host=alert.host,
        source_type=alert.event.source_type.value,
        destination=dest,
        volume_human=_fmt_bytes(alert.estimated_bytes),
        estimated_bytes=alert.estimated_bytes,
        score=alert.score,
        severity=alert.severity.value,
        techniques=", ".join(techniques(ftypes)),
        staging_answer="Yes" if staging_yes else "No direct staging indicator in this event",
        volume_answer="Yes" if vol_yes else "Collection/staging phase only",
        findings=findings,
        suppressed=", ".join(alert.suppressed) or "none",
    )


def render_incident(inc: Incident) -> str:
    timeline = "\n".join(
        f"- `{step.timestamp.isoformat()}` | **{step.stage.value.upper()}** "
        f"(`{step.finding_type.value}`) — {step.summary} "
        f"(`{_fmt_bytes(step.estimated_bytes)}`)"
        for step in inc.timeline
    )
    return INCIDENT_TEMPLATE.format(
        incident_id=inc.id,
        start_time=inc.start_time.isoformat(),
        end_time=inc.end_time.isoformat(),
        user=inc.user,
        host=inc.host,
        stages=" -> ".join(s.value for s in inc.stages),
        destinations=", ".join(inc.destinations) or "local/removable media",
        volume_human=_fmt_bytes(inc.estimated_bytes),
        estimated_bytes=inc.estimated_bytes,
        score=inc.score,
        severity=inc.severity.value,
        techniques=", ".join(techniques(inc.finding_types)),
        explanation=inc.explanation,
        timeline=timeline,
    )


def render_html_dashboard(
    alerts: list[Alert],
    incidents: list[Incident],
    *,
    total_events: int = 0,
) -> str:
    sev_counts = Counter(a.severity.value for a in alerts)
    all_techs = Counter(
        t for a in alerts for t in techniques([f.type for f in a.findings])
    )
    user_volumes: Counter = Counter()
    for a in alerts:
        if a.event.source_type.value in {"proxy_upload", "cloud_upload", "usb_event"}:
            user_volumes[a.user] += a.estimated_bytes

    total_exfil_bytes = sum(user_volumes.values())
    tech_badges = "".join(
        f'<span class="pill">{html.escape(t)} — {html.escape(TECHNIQUE_NAMES.get(t, ""))} '
        f"({cnt})</span>"
        for t, cnt in sorted(all_techs.items())
    ) or '<span class="muted">No ATT&amp;CK techniques triggered</span>'

    user_rows = "".join(
        f"<tr><td><code>{html.escape(u)}</code></td>"
        f"<td><strong>{html.escape(_fmt_bytes(b))}</strong> ({b:,} B)</td></tr>"
        for u, b in user_volumes.most_common()
    ) or '<tr><td colspan="2" class="muted">No anomalous outbound transfers</td></tr>'

    inc_cards = []
    for inc in incidents:
        sev = inc.severity.value
        color = _SEV_COLOR.get(sev, "#94a3b8")
        chain = " -> ".join(s.value.upper() for s in inc.stages)
        steps_html = "".join(
            f"<li><code>{html.escape(st.timestamp.isoformat())}</code> "
            f"<strong>[{html.escape(st.stage.value.upper())}]</strong> "
            f"{html.escape(st.summary)} "
            f"<code>{html.escape(_fmt_bytes(st.estimated_bytes))}</code></li>"
            for st in inc.timeline
        )
        inc_cards.append(
            f'<div class="card incident-card">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"INCIDENT {html.escape(sev.upper())} ({inc.score}/100)</span>"
            f"<code>{html.escape(inc.user)}</code> @ <code>{html.escape(inc.host)}</code>"
            f"<strong>{html.escape(_fmt_bytes(inc.estimated_bytes))}</strong>"
            f"</div>"
            f'<div class="meta">Chain: <code>{html.escape(chain)}</code> | '
            f"Destinations: <code>{html.escape(', '.join(inc.destinations) or 'USB')}</code></div>"
            f"<p>{html.escape(inc.explanation)}</p>"
            f"<ul>{steps_html}</ul>"
            f"</div>"
        )
    inc_html = "".join(inc_cards) or '<div class="card muted">No multi-stage incidents.</div>'

    alert_cards = []
    for a in sorted(alerts, key=lambda x: (-x.score, x.ts)):
        sev = a.severity.value
        color = _SEV_COLOR.get(sev, "#94a3b8")
        techs = ", ".join(techniques([f.type for f in a.findings]))
        dest = a.event.dest_domain or a.event.device_id or a.event.file_path or "local"
        items = "".join(
            f"<li><strong>{html.escape(f.type.value)}</strong> — {html.escape(f.reason)} "
            f"<code>{html.escape(json.dumps(f.evidence))}</code></li>"
            for f in a.findings
        )
        alert_cards.append(
            f'<div class="card alert-card" data-severity="{html.escape(sev)}">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"{html.escape(sev.upper())} ({a.score}/100)</span>"
            f"<code>{html.escape(a.user)}</code> @ <code>{html.escape(a.host)}</code>"
            f"→ <code>{html.escape(str(dest))}</code>"
            f'<span class="muted">{html.escape(a.ts.isoformat())}</span>'
            f"</div>"
            f'<div class="meta">Volume: <strong>'
            f"{html.escape(_fmt_bytes(a.estimated_bytes))}</strong> "
            f"| ATT&amp;CK: <code>{html.escape(techs)}</code></div>"
            f"<ul>{items}</ul>"
            f"</div>"
        )
    alerts_html = "".join(alert_cards) or '<div class="card muted">No alerts generated.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ExfilGuard — Data Exfiltration &amp; DLP Dashboard</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px;
  }}
  h1, h2 {{ margin: 0 0 12px; }}
  .subtitle {{ color: #94a3b8; margin-bottom: 24px; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px; margin-bottom: 24px;
  }}
  .kpi {{
    background: #1e293b; border: 1px solid #334155;
    border-radius: 10px; padding: 14px;
  }}
  .kpi .num {{ font-size: 24px; font-weight: 700; margin-top: 6px; }}
  .card {{
    background: #1e293b; border: 1px solid #334155;
    border-radius: 10px; padding: 16px; margin-bottom: 14px;
  }}
  .incident-card {{ border-left: 4px solid #ef4444; }}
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
  .muted {{ color: #94a3b8; font-size: 12px; }}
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
  <h1>ExfilGuard — Data Exfiltration &amp; DLP Analytics Dashboard</h1>
  <div class="subtitle">
    Endpoint collection, staging, compression, cloud/USB DLP, and multi-stage correlation
  </div>

  <div class="grid">
    <div class="kpi"><div class="muted">Events Analyzed</div>
      <div class="num">{total_events}</div></div>
    <div class="kpi"><div class="muted">Correlated Incidents</div>
      <div class="num" style="color:#f43f5e">{len(incidents)}</div></div>
    <div class="kpi"><div class="muted">Alerts</div>
      <div class="num">{len(alerts)}</div></div>
    <div class="kpi"><div class="muted">Flagged Transfer Vol</div>
      <div class="num" style="color:#fbbf24">
        {html.escape(_fmt_bytes(total_exfil_bytes))}</div></div>
    <div class="kpi"><div class="muted">Critical Alerts</div>
      <div class="num" style="color:#ef4444">{sev_counts.get("critical", 0)}</div></div>
    <div class="kpi"><div class="muted">High Alerts</div>
      <div class="num" style="color:#f97316">{sev_counts.get("high", 0)}</div></div>
  </div>

  <div class="card">
    <h2>MITRE ATT&amp;CK Coverage</h2>
    <div>{tech_badges}</div>
  </div>

  <div class="card">
    <h2>Affected Users &amp; Flagged Transfer Volume</h2>
    <table><thead><tr><th>User</th><th>Flagged Transfer Volume</th></tr></thead>
      <tbody>{user_rows}</tbody></table>
  </div>

  <h2>Correlated Multi-Stage Incidents</h2>
  <div>{inc_html}</div>

  <h2>Evidence Timeline &amp; Alerts</h2>
  <div class="filters">
    <button class="active" onclick="filterSev('all', this)">All</button>
    <button onclick="filterSev('critical', this)">Critical</button>
    <button onclick="filterSev('high', this)">High</button>
    <button onclick="filterSev('medium', this)">Medium</button>
    <button onclick="filterSev('low', this)">Low</button>
  </div>
  <div id="alerts">{alerts_html}</div>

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


def write_reports(
    alerts: list[Alert],
    incidents: list[Incident],
    directory: Path,
    *,
    total_events: int = 0,
) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for alert in alerts:
        path = directory / f"{alert.severity.value}-{alert.id[:8]}.md"
        path.write_text(render_alert(alert), encoding="utf-8")
        paths.append(path)

    for inc in incidents:
        path = directory / f"incident-{inc.severity.value}-{inc.id[:8]}.md"
        path.write_text(render_incident(inc), encoding="utf-8")
        paths.append(path)

    json_path = directory / "alerts.json"
    payload = {
        "summary": {
            "total_events": total_events,
            "total_alerts": len(alerts),
            "total_incidents": len(incidents),
        },
        "incidents": [
            {**inc.to_dict(), "techniques": techniques(inc.finding_types)} for inc in incidents
        ],
        "alerts": [
            {**a.to_dict(), "techniques": techniques([f.type for f in a.findings])} for a in alerts
        ],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    paths.append(json_path)

    html_path = directory / "exfilguard_dashboard.html"
    html_path.write_text(
        render_html_dashboard(alerts, incidents, total_events=total_events),
        encoding="utf-8",
    )
    paths.append(html_path)
    return paths
