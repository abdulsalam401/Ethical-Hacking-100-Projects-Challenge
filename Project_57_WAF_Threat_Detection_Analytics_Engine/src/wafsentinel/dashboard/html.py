"""Interactive HTML SOC analyst dashboard for WAFSentinel."""

from __future__ import annotations

import html
import json
from collections import Counter

from ..correlation.timeline import Campaign
from ..detection.engine import Alert
from ..mapping.mitre import TECHNIQUE_NAMES, techniques
from ..schema.enums import WafAction

_SEV_COLOR = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#94a3b8",
}


def render_html_dashboard(
    alerts: list[Alert],
    campaigns: list[Campaign],
    *,
    total_requests: int = 0,
) -> str:
    sev_counts = Counter(a.severity.value for a in alerts)
    blocked_cnt = sum(1 for a in alerts if a.waf_action is WafAction.BLOCK)
    allowed_cnt = len(alerts) - blocked_cnt

    top_ips = Counter(a.src_ip for a in alerts).most_common(8)
    top_eps = Counter(a.endpoint for a in alerts).most_common(8)
    cat_counts = Counter(f.type.value for a in alerts for f in a.findings).most_common()
    tech_counts = Counter(
        t for a in alerts for t in techniques([f.type for f in a.findings])
    )

    ip_rows = "".join(
        f"<tr><td><code>{html.escape(ip)}</code></td><td>{cnt}</td></tr>"
        for ip, cnt in top_ips
    ) or '<tr><td colspan="2" class="muted">None</td></tr>'

    ep_rows = "".join(
        f"<tr><td><code>{html.escape(ep)}</code></td><td>{cnt}</td></tr>"
        for ep, cnt in top_eps
    ) or '<tr><td colspan="2" class="muted">None</td></tr>'

    cat_rows = "".join(
        f"<tr><td><code>{html.escape(cat)}</code></td><td>{cnt}</td></tr>"
        for cat, cnt in cat_counts
    ) or '<tr><td colspan="2" class="muted">None</td></tr>'

    tech_pills = "".join(
        f'<span class="pill">{html.escape(t)} — {html.escape(TECHNIQUE_NAMES.get(t, ""))} '
        f"({cnt})</span>"
        for t, cnt in sorted(tech_counts.items())
    ) or '<span class="muted">None</span>'

    camp_cards = []
    for c in campaigns:
        color = _SEV_COLOR.get(c.severity.value, "#94a3b8")
        cats = ", ".join(x.value for x in c.categories)
        steps_html = "".join(
            f"<li><code>{html.escape(st.timestamp.isoformat())}</code> "
            f"<code>{html.escape(st.method)} {html.escape(st.endpoint)}</code> "
            f"[{html.escape(st.waf_action.value)} / {st.status}] — "
            f"{html.escape(', '.join(x.value for x in st.categories))}</li>"
            for st in c.timeline
        )
        camp_cards.append(
            f'<div class="card camp-card">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"CAMPAIGN {html.escape(c.severity.value.upper())} ({c.score}/100)</span>"
            f"<code>{html.escape(c.src_ip)}</code> → "
            f"<code>{html.escape(', '.join(c.hosts))}</code>"
            f"<span>Blocked: {c.blocked_count} | Allowed/Log: {c.allowed_count}</span>"
            f"</div>"
            f'<div class="meta">Categories: <code>{html.escape(cats)}</code></div>'
            f"<ul>{steps_html}</ul>"
            f"</div>"
        )
    camp_html = "".join(camp_cards) or '<div class="card muted">No multi-alert campaigns.</div>'

    alert_cards = []
    for a in sorted(alerts, key=lambda x: (-x.score, x.ts)):
        sev = a.severity.value
        color = _SEV_COLOR.get(sev, "#94a3b8")
        techs = ", ".join(techniques([f.type for f in a.findings]))
        act_cls = "blocked" if a.waf_action is WafAction.BLOCK else "allowed"
        items = "".join(
            f"<li><strong>{html.escape(f.type.value)}</strong> — {html.escape(f.reason)} "
            f"<code>{html.escape(json.dumps(f.evidence))}</code></li>"
            for f in a.findings
        )
        alert_cards.append(
            f'<div class="card alert-card" data-severity="{html.escape(sev)}" '
            f'data-action="{act_cls}">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"{html.escape(sev.upper())} ({a.score}/100)</span>"
            f'<span class="act-pill {act_cls}">{html.escape(a.waf_action.value.upper())} '
            f"({a.status})</span>"
            f"<code>{html.escape(a.src_ip)}</code> → "
            f"<code>{html.escape(a.method)} {html.escape(a.host)}{html.escape(a.endpoint)}</code>"
            f'<span class="muted">{html.escape(a.ts.isoformat())}</span>'
            f"</div>"
            f'<div class="meta">Rule: <code>{html.escape(a.event.rule_id or "custom")}</code> | '
            f"ATT&amp;CK: <code>{html.escape(techs)}</code> | "
            f"Source: <code>{html.escape(a.event.source_type.value)}</code></div>"
            f"<ul>{items}</ul>"
            f"</div>"
        )
    alerts_html = "".join(alert_cards) or '<div class="card muted">No alerts generated.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WAFSentinel — WAF Threat Detection Dashboard</title>
<style>
  body {{
    font-family: system-ui, -apple-system, sans-serif;
    background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px;
  }}
  h1, h2, h3 {{ margin: 0 0 12px; }}
  .subtitle {{ color: #94a3b8; margin-bottom: 24px; }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 12px; margin-bottom: 24px;
  }}
  .two-col {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 14px; margin-bottom: 20px;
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
  .camp-card {{ border-left: 4px solid #f97316; }}
  .card-head {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px;
  }}
  .badge {{
    color: #0b1120; font-weight: 700; padding: 3px 8px;
    border-radius: 6px; font-size: 12px;
  }}
  .act-pill {{
    font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 4px;
  }}
  .act-pill.blocked {{ background: #14532d; color: #86efac; }}
  .act-pill.allowed {{ background: #7f1d1d; color: #fca5a5; }}
  .pill {{
    display: inline-block; background: #0f172a; border: 1px solid #38bdf8;
    color: #7dd3fc; padding: 4px 10px; border-radius: 999px;
    font-size: 12px; margin: 4px 6px 4px 0;
  }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 8px; }}
  .muted {{ color: #94a3b8; font-size: 12px; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 7px; border-bottom: 1px solid #334155; }}
  .filters {{ margin-bottom: 16px; display: flex; gap: 8px; flex-wrap: wrap; }}
  button {{
    background: #1e293b; color: #e2e8f0; border: 1px solid #475569;
    border-radius: 6px; padding: 6px 12px; cursor: pointer;
  }}
  button.active {{ background: #0284c7; border-color: #38bdf8; }}
</style>
</head>
<body>
  <h1>WAFSentinel — WAF Threat Detection &amp; Analytics Dashboard</h1>
  <div class="subtitle">
    ModSecurity, AWS WAF, Cloudflare &amp; reverse-proxy analytics with MITRE ATT&amp;CK mapping
  </div>

  <div class="grid">
    <div class="kpi"><div class="muted">Total Requests</div>
      <div class="num">{total_requests}</div></div>
    <div class="kpi"><div class="muted">Malicious Alerts</div>
      <div class="num">{len(alerts)}</div></div>
    <div class="kpi"><div class="muted">WAF Blocked</div>
      <div class="num" style="color:#4ade80">{blocked_cnt}</div></div>
    <div class="kpi"><div class="muted">WAF Allowed / Log</div>
      <div class="num" style="color:#f87171">{allowed_cnt}</div></div>
    <div class="kpi"><div class="muted">Critical / High</div>
      <div class="num" style="color:#ef4444">
        {sev_counts.get("critical", 0)} / {sev_counts.get("high", 0)}</div></div>
    <div class="kpi"><div class="muted">Medium / Low</div>
      <div class="num" style="color:#eab308">
        {sev_counts.get("medium", 0)} / {sev_counts.get("low", 0)}</div></div>
  </div>

  <div class="card">
    <h3>MITRE ATT&amp;CK Mapping</h3>
    <div>{tech_pills}</div>
  </div>

  <div class="two-col">
    <div class="card">
      <h3>Top Attacking Source IPs</h3>
      <table><thead><tr><th>Source IP</th><th>Alerts</th></tr></thead>
        <tbody>{ip_rows}</tbody></table>
    </div>
    <div class="card">
      <h3>Most Targeted Endpoints</h3>
      <table><thead><tr><th>Endpoint</th><th>Alerts</th></tr></thead>
        <tbody>{ep_rows}</tbody></table>
    </div>
    <div class="card">
      <h3>Attack-Category Breakdown</h3>
      <table><thead><tr><th>Category</th><th>Count</th></tr></thead>
        <tbody>{cat_rows}</tbody></table>
    </div>
  </div>

  <h2>Attack Timelines by Source IP</h2>
  <div>{camp_html}</div>

  <h2>Alert Investigation Details</h2>
  <div class="filters">
    <button class="active" onclick="filterAlerts('all', 'all', this)">All</button>
    <button onclick="filterAlerts('critical', 'all', this)">Critical</button>
    <button onclick="filterAlerts('high', 'all', this)">High</button>
    <button onclick="filterAlerts('medium', 'all', this)">Medium</button>
    <button onclick="filterAlerts('all', 'allowed', this)">Allowed Only</button>
    <button onclick="filterAlerts('all', 'blocked', this)">Blocked Only</button>
  </div>
  <div id="alerts">{alerts_html}</div>

<script>
function filterAlerts(sev, act, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.alert-card').forEach(el => {{
    const sOk = (sev === 'all' || el.dataset.severity === sev);
    const aOk = (act === 'all' || el.dataset.action === act);
    el.style.display = (sOk && aOk) ? 'block' : 'none';
  }});
}}
</script>
</body>
</html>
"""
