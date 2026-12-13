from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .detect.engine import Alert
from .mapping.mitre import TECHNIQUE_NAMES, techniques

TEMPLATE = """# ProcGuard Alert {alert_id}

| Field | Value |
|---|---|
| Time (UTC) | {ts} |
| Host | `{host}` |
| User | `{user}` |
| Process | `{exe_name}` (PID {pid}, PPID {ppid}, parent `{parent_name}`) |
| Integrity | `{integrity}` |
| Risk score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Investigation Summary

- **Root Initiator**: `{root_proc}`
- **Lineage**: `{lineage}`
- **Command Line**: `{cmdline}`

## Reconstructed Process Tree

```text
{tree_ascii}
```

## Findings

{findings}

## Recommended SOC Actions

1. Isolate `{host}` if unauthorized payload execution or privilege escalation is confirmed.
2. Inspect the root process `{root_proc}` and any child processes spawned after `{ts}`.
3. Acquire volatile memory / binary hash (`{sha256}`) for malware triage.
4. Check persistence artifacts (Scheduled Tasks, Run keys, cron, systemd units).

## Suppressed Duplicates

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
        f"- **{f.type.value}** — {f.reason}\n  - evidence: `{f.evidence}`"
        for f in alert.findings
    )
    root_proc = alert.lineage[0] if alert.lineage else alert.exe_name
    return TEMPLATE.format(
        alert_id=alert.id,
        ts=alert.ts.isoformat(),
        host=alert.host,
        user=alert.user,
        exe_name=alert.exe_name,
        pid=alert.pid,
        ppid=alert.event.ppid,
        parent_name=alert.event.parent_name or "unknown",
        integrity=alert.event.integrity_level.value,
        score=alert.score,
        severity=alert.severity.value,
        techniques=", ".join(techniques([f.type for f in alert.findings])),
        root_proc=root_proc,
        lineage=" -> ".join(alert.lineage) or alert.exe_name,
        cmdline=alert.event.cmdline,
        tree_ascii=alert.process_tree_ascii or alert.exe_name,
        findings=findings,
        sha256=alert.event.sha256 or "n/a",
        suppressed=", ".join(alert.suppressed) or "none",
    )


def _render_tree_html(node: dict) -> str:
    if not node:
        return ""
    cls = "tree-node tree-hit" if node.get("highlighted") else "tree-node"
    exe = html.escape(str(node.get("exe_name", "")))
    pid = node.get("pid", "")
    user = html.escape(str(node.get("user", "")))
    integ = html.escape(str(node.get("integrity", "")))
    cmd = html.escape(str(node.get("cmdline", "")))
    badge = ' <span class="hit-tag">TRIGGER</span>' if node.get("highlighted") else ""
    children_html = "".join(_render_tree_html(c) for c in node.get("children", []))
    sub = f"<ul>{children_html}</ul>" if children_html else ""
    return (
        f'<li class="{cls}">'
        f"<code>{exe}</code> <span class=\"muted\">pid={pid} user={user} ({integ})</span>"
        f'{badge}<div class="cmd">{cmd}</div>{sub}</li>'
    )


def render_html_dashboard(
    alerts: list[Alert],
    *,
    total_events: int = 0,
    total_trees: int = 0,
) -> str:
    sev_counts = Counter(a.severity.value for a in alerts)
    all_techs = Counter(
        t for a in alerts for t in techniques([f.type for f in a.findings])
    )
    finding_counts = Counter(f.type.value for a in alerts for f in a.findings)

    tech_badges = "".join(
        f'<span class="pill">{html.escape(t)} — {html.escape(TECHNIQUE_NAMES.get(t, ""))} '
        f"({cnt})</span>"
        for t, cnt in sorted(all_techs.items())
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
        lineage = " -> ".join(a.lineage) or a.exe_name
        items = "".join(
            f"<li><strong>{html.escape(f.type.value)}</strong> — {html.escape(f.reason)} "
            f"<code>{html.escape(json.dumps(f.evidence))}</code></li>"
            for f in a.findings
        )
        tree_ul = _render_tree_html(a.process_tree)
        cards.append(
            f'<div class="card alert-card" data-severity="{html.escape(sev)}">'
            f'<div class="card-head">'
            f'<span class="badge" style="background:{color}">'
            f"{html.escape(sev.upper())} ({a.score}/100)</span>"
            f"<code>{html.escape(a.host)}</code> · "
            f"<code>{html.escape(a.user)}</code> · "
            f"<code>{html.escape(a.exe_name)}</code> (pid={a.pid})"
            f'<span class="muted">{html.escape(a.ts.isoformat())}</span>'
            f"</div>"
            f'<div class="meta">Lineage: <code>{html.escape(lineage)}</code> | '
            f"ATT&amp;CK: <code>{html.escape(techs)}</code></div>"
            f"<ul>{items}</ul>"
            f'<details open><summary>Process Tree</summary>'
            f'<ul class="tree">{tree_ul}</ul></details>'
            f"</div>"
        )

    cards_html = "".join(cards) or '<div class="card muted">No alerts generated.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ProcGuard — Endpoint Process Behavior Dashboard</title>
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
  .kpi .num {{ font-size: 26px; font-weight: 700; margin-top: 6px; }}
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
  .tree, .tree ul {{ list-style: none; padding-left: 18px; border-left: 1px dashed #475569; }}
  .tree-node {{ margin: 6px 0; }}
  .tree-hit > code {{ border: 1px solid #ef4444; color: #fca5a5; }}
  .hit-tag {{
    background: #ef4444; color: #fff; font-size: 10px; font-weight: 700;
    padding: 1px 6px; border-radius: 4px; margin-left: 6px;
  }}
  .cmd {{ color: #cbd5e1; font-family: monospace; font-size: 12px; margin-top: 2px; }}
  summary {{ cursor: pointer; color: #7dd3fc; font-weight: 600; margin-top: 8px; }}
</style>
</head>
<body>
  <h1>ProcGuard — Endpoint Process Behavior Dashboard</h1>
  <div class="subtitle">
    Process-tree reconstruction, Sysmon &amp; auditd normalization, and MITRE ATT&amp;CK triage
  </div>

  <div class="grid">
    <div class="kpi"><div class="muted">Events Analyzed</div>
      <div class="num">{total_events}</div></div>
    <div class="kpi"><div class="muted">Process Trees</div>
      <div class="num">{total_trees}</div></div>
    <div class="kpi"><div class="muted">Total Alerts</div>
      <div class="num">{len(alerts)}</div></div>
    <div class="kpi"><div class="muted">Critical</div>
      <div class="num" style="color:#ef4444">{sev_counts.get("critical", 0)}</div></div>
    <div class="kpi"><div class="muted">High</div>
      <div class="num" style="color:#f97316">{sev_counts.get("high", 0)}</div></div>
    <div class="kpi"><div class="muted">Medium</div>
      <div class="num" style="color:#eab308">{sev_counts.get("medium", 0)}</div></div>
  </div>

  <div class="card">
    <h2>MITRE ATT&amp;CK Coverage</h2>
    <div>{tech_badges}</div>
  </div>

  <div class="card">
    <h2>Findings Breakdown</h2>
    <table><thead><tr><th>Detector</th><th>Count</th></tr></thead>
      <tbody>{finding_rows}</tbody></table>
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


def write_reports(
    alerts: list[Alert],
    directory: Path,
    *,
    total_events: int = 0,
    total_trees: int = 0,
) -> list[Path]:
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

    html_path = directory / "procguard_dashboard.html"
    html_path.write_text(
        render_html_dashboard(alerts, total_events=total_events, total_trees=total_trees),
        encoding="utf-8",
    )
    paths.append(html_path)
    return paths
