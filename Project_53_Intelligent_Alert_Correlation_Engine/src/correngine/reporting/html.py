"""Self-contained HTML SOC incident dashboard and investigation report."""

# ruff: noqa: E501

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path
from typing import Any

from ..correlation.models import CorrelationResult, Incident

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _badge(label: str, css_class: str) -> str:
    return f'<span class="badge {css_class}">{escape(label)}</span>'


def _format_time(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.1f}h"


def _entity_row(label: str, values: list[str]) -> str:
    if not values:
        return ""
    chips = "".join(f'<span class="chip">{escape(value)}</span>' for value in values)
    return f'<div class="entity-row"><span>{escape(label)}</span><div>{chips}</div></div>'


def _incident_card(incident: Incident) -> str:
    severity_class = incident.severity.value
    priority_class = incident.priority.split()[0].lower()
    techniques = "".join(
        f'<span class="technique">{escape(technique)}</span>'
        for technique in incident.mitre_techniques
    ) or '<span class="muted">No technique mapped</span>'
    tactics = "".join(
        f'<span class="chip">{escape(tactic)}</span>' for tactic in incident.mitre_tactics
    ) or '<span class="muted">No tactic mapped</span>'
    actions = "".join(
        f"<li>{escape(action)}</li>" for action in incident.recommended_actions
    )
    timeline = "".join(
        (
            '<li class="timeline-item">'
            f'<div class="timeline-time">{_format_time(entry.event_time)}</div>'
            f'<div class="timeline-body"><strong>{escape(entry.summary)}</strong>'
            f'<div class="timeline-meta">{escape(entry.source_type.value)} · '
            f'{escape(entry.severity.value)} · {escape(entry.outcome.value)}'
            f"{' · ' + escape(', '.join(entry.mitre_techniques)) if entry.mitre_techniques else ''}"
            "</div></div></li>"
        )
        for entry in incident.timeline
    )
    score_rows = "".join(
        (
            "<tr>"
            f"<td>{escape(component.name)}</td>"
            f"<td>{component.input_score:.1f}</td>"
            f"<td>{component.weight:.2f}</td>"
            f"<td>{component.points:.2f}</td>"
            f"<td>{escape(component.rationale)}</td>"
            "</tr>"
        )
        for component in incident.score_components
    )
    confidence_rows = "".join(
        (
            "<tr>"
            f"<td>{escape(component.name)}</td>"
            f"<td>{component.points:.1f}</td>"
            f"<td>{escape(component.rationale)}</td>"
            "</tr>"
        )
        for component in incident.confidence_components
    )
    search_text = " ".join(
        [
            incident.incident_id,
            incident.title,
            incident.summary,
            incident.rule_id,
            *incident.entities.hosts,
            *incident.entities.users,
            *incident.entities.src_ips,
            *incident.entities.dst_ips,
            *incident.mitre_techniques,
        ]
    ).lower()

    return f"""
    <article class="incident-card" data-severity="{escape(severity_class)}"
      data-priority="{escape(priority_class)}" data-search="{escape(search_text, quote=True)}">
      <header class="incident-head">
        <div>
          <div class="eyebrow">{escape(incident.incident_id)} · {escape(incident.rule_id)}</div>
          <h2>{escape(incident.title)}</h2>
          <p class="summary">{escape(incident.summary)}</p>
        </div>
        <div class="badge-stack">
          {_badge(incident.priority, "priority " + priority_class)}
          {_badge(incident.severity.value.upper(), "severity " + severity_class)}
          {_badge(f"Confidence {incident.confidence:.0f}%", "confidence")}
        </div>
      </header>

      <div class="metrics">
        <div><span>Priority score</span><strong>{incident.priority_score:.2f}</strong></div>
        <div><span>Events</span><strong>{incident.event_count}</strong></div>
        <div><span>First seen</span><strong>{_format_time(incident.first_seen)}</strong></div>
        <div><span>Duration</span><strong>{_format_duration(incident.duration_seconds)}</strong></div>
        <div><span>Asset criticality</span><strong>{escape(incident.asset_criticality.value)}</strong></div>
      </div>

      <div class="grid-two">
        <section>
          <h3>Entities</h3>
          {_entity_row("Hosts", incident.entities.hosts)}
          {_entity_row("Users", incident.entities.users)}
          {_entity_row("Source IPs", incident.entities.src_ips)}
          {_entity_row("Destination IPs", incident.entities.dst_ips)}
          {_entity_row("Domains", incident.entities.domains)}
          {_entity_row("Processes", incident.entities.processes)}
          {_entity_row("Files", incident.entities.files)}
        </section>
        <section>
          <h3>ATT&CK</h3>
          <div class="techniques">{techniques}</div>
          <div class="entity-row"><span>Tactics</span><div>{tactics}</div></div>
          <h3>Confidence</h3>
          <p>{incident.confidence:.1f}% <span class="muted">({escape(incident.confidence_label)})</span></p>
          <details>
            <summary>Confidence breakdown</summary>
            <table class="score-table">
              <thead><tr><th>Component</th><th>Points</th><th>Rationale</th></tr></thead>
              <tbody>{confidence_rows}</tbody>
            </table>
          </details>
        </section>
      </div>

      <details class="section-details" open>
        <summary>Incident timeline ({incident.event_count} events)</summary>
        <ol class="timeline">{timeline}</ol>
      </details>

      <div class="grid-two">
        <section>
          <h3>Priority scoring</h3>
          <table class="score-table">
            <thead><tr><th>Component</th><th>Input</th><th>Weight</th><th>Points</th><th>Rationale</th></tr></thead>
            <tbody>{score_rows}</tbody>
          </table>
        </section>
        <section>
          <h3>Recommended investigation steps</h3>
          <ul class="actions">{actions}</ul>
        </section>
      </div>
    </article>
    """


def render_html_dashboard(
    result: CorrelationResult,
    *,
    ingestion_reports: list[dict[str, Any]] | None = None,
) -> str:
    """Render a self-contained dashboard suitable for sharing with analysts."""
    severity_counts = Counter(incident.severity.value for incident in result.incidents)
    priority_counts = Counter(incident.priority.split()[0] for incident in result.incidents)
    technique_counts = Counter(
        technique for incident in result.incidents for technique in incident.mitre_techniques
    )
    top_techniques = ", ".join(
        f"{technique} ({count})" for technique, count in technique_counts.most_common(6)
    ) or "None"
    severity_mix = ", ".join(
        f"{name} {count}" for name, count in severity_counts.items()
    ) or "none"
    p1_count = priority_counts.get("P1", 0)
    p2_count = priority_counts.get("P2", 0)

    severity_options = "".join(
        f'<option value="{severity}">{severity.title()}</option>'
        for severity in SEVERITY_ORDER
        if severity_counts.get(severity)
    )
    incident_cards = "".join(_incident_card(incident) for incident in result.incidents)
    if not incident_cards:
        incident_cards = """
        <section class="empty-state">
          <h2>No correlated incidents</h2>
          <p>The selected events did not meet any correlation rule threshold.</p>
        </section>
        """

    duplicate_rows = "".join(
        (
            "<tr>"
            f"<td>{escape(group.host)}</td>"
            f"<td>{escape(group.action)}</td>"
            f"<td>{group.count}</td>"
            f"<td>{_format_time(group.first_seen)}</td>"
            f"<td>{escape(', '.join(group.sources))}</td>"
            f"<td><code>{escape(group.fingerprint[:20])}…</code></td>"
            "</tr>"
        )
        for group in result.duplicate_groups
    )
    duplicate_section = ""
    if duplicate_rows:
        duplicate_section = f"""
        <section class="panel">
          <h2>Duplicate alerts suppressed</h2>
          <p class="muted">Exact duplicate fingerprints are collapsed before correlation.</p>
          <table class="data-table">
            <thead><tr><th>Host</th><th>Action</th><th>Copies</th><th>First seen</th><th>Sources</th><th>Fingerprint</th></tr></thead>
            <tbody>{duplicate_rows}</tbody>
          </table>
        </section>
        """

    ingestion_rows = ""
    if ingestion_reports:
        ingestion_rows = "".join(
            (
                "<tr>"
                f"<td>{escape(str(report.get('source_file', '')))}</td>"
                f"<td>{report.get('accepted', 0)}</td>"
                f"<td>{report.get('quarantined', 0)}</td>"
                "</tr>"
            )
            for report in ingestion_reports
        )
        ingestion_rows = f"""
        <section class="panel">
          <h2>Ingestion summary</h2>
          <table class="data-table">
            <thead><tr><th>Source file</th><th>Accepted</th><th>Quarantined</th></tr></thead>
            <tbody>{ingestion_rows}</tbody>
          </table>
        </section>
        """

    generated = _format_time(result.generated_at)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Incident Dashboard — Project 53</title>
<style>
:root {{
  --bg: #0b1120; --panel: #111a2e; --panel2: #16213a; --line: #263451;
  --text: #e5edf8; --muted: #92a4c0; --accent: #38bdf8;
  --critical: #ef4444; --high: #f97316; --medium: #eab308; --low: #22c55e; --info: #64748b;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; background: radial-gradient(circle at 20% 0%, #172554 0, var(--bg) 40%);
  color: var(--text); font: 14px/1.5 Inter, Segoe UI, Roboto, sans-serif;
}}
.wrap {{ max-width: 1400px; margin: 0 auto; padding: 28px 22px 64px; }}
.hero {{ display: flex; justify-content: space-between; gap: 20px; align-items: flex-start; }}
.eyebrow {{ color: var(--accent); font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }}
h1 {{ margin: 8px 0 6px; font-size: 32px; line-height: 1.15; }}
h2 {{ margin: 0; font-size: 20px; }}
h3 {{ margin: 18px 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }}
.subtitle {{ color: var(--muted); max-width: 800px; margin: 0; }}
.kpis {{ display: grid; grid-template-columns: repeat(5, minmax(130px, 1fr)); gap: 12px; margin: 24px 0; }}
.kpi, .panel, .incident-card {{ background: linear-gradient(160deg, var(--panel), var(--panel2)); border: 1px solid var(--line); border-radius: 14px; }}
.kpi {{ padding: 16px; }}
.kpi span {{ display: block; color: var(--muted); font-size: 12px; }}
.kpi strong {{ display: block; margin-top: 4px; font-size: 28px; }}
.panel {{ padding: 18px; margin: 18px 0; }}
.filters {{ display: flex; flex-wrap: wrap; gap: 12px; padding: 14px; margin: 20px 0; background: rgba(17,26,46,.7); border: 1px solid var(--line); border-radius: 12px; position: sticky; top: 8px; z-index: 5; backdrop-filter: blur(10px); }}
.filters input, .filters select {{ background: var(--bg); color: var(--text); border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; font: inherit; }}
.filters input {{ flex: 1; min-width: 240px; }}
.incident-card {{ padding: 20px; margin: 18px 0; border-left: 4px solid var(--line); }}
.incident-card[data-severity="critical"] {{ border-left-color: var(--critical); }}
.incident-card[data-severity="high"] {{ border-left-color: var(--high); }}
.incident-card[data-severity="medium"] {{ border-left-color: var(--medium); }}
.incident-card[data-severity="low"] {{ border-left-color: var(--low); }}
.incident-head {{ display: flex; justify-content: space-between; gap: 18px; }}
.summary {{ color: #c7d5e9; max-width: 900px; }}
.badge-stack {{ display: flex; gap: 8px; align-items: flex-start; flex-wrap: wrap; justify-content: flex-end; min-width: 210px; }}
.badge {{ display: inline-block; padding: 5px 9px; border-radius: 999px; font-size: 11px; font-weight: 800; letter-spacing: .04em; white-space: nowrap; }}
.badge.priority.p1 {{ background: #7f1d1d; color: #fecaca; }}
.badge.priority.p2 {{ background: #7c2d12; color: #fed7aa; }}
.badge.priority.p3 {{ background: #713f12; color: #fef08a; }}
.badge.priority.p4 {{ background: #14532d; color: #bbf7d0; }}
.badge.severity.critical {{ background: var(--critical); color: #fff; }}
.badge.severity.high {{ background: var(--high); color: #111; }}
.badge.severity.medium {{ background: var(--medium); color: #111; }}
.badge.severity.low {{ background: var(--low); color: #111; }}
.badge.severity.info {{ background: var(--info); color: #fff; }}
.badge.confidence {{ background: #1e3a5f; color: #bae6fd; }}
.metrics {{ display: grid; grid-template-columns: repeat(5, minmax(110px, 1fr)); gap: 10px; margin: 18px 0; }}
.metrics div {{ background: rgba(11,17,32,.7); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; }}
.metrics span {{ display: block; color: var(--muted); font-size: 11px; }}
.metrics strong {{ display: block; margin-top: 3px; font-size: 14px; }}
.grid-two {{ display: grid; grid-template-columns: 1fr 1fr; gap: 22px; }}
.entity-row {{ display: grid; grid-template-columns: 110px 1fr; gap: 10px; padding: 7px 0; border-bottom: 1px dashed rgba(38,52,81,.7); }}
.entity-row > span {{ color: var(--muted); font-size: 12px; }}
.chip {{ display: inline-block; padding: 3px 8px; margin: 2px 4px 2px 0; border-radius: 6px; background: #1e293b; border: 1px solid #334155; font-size: 12px; }}
.technique {{ display: inline-block; padding: 4px 8px; margin: 2px 4px 2px 0; border-radius: 6px; background: #0c4a6e; color: #bae6fd; font-weight: 700; font-size: 12px; }}
.muted {{ color: var(--muted); }}
.timeline {{ list-style: none; margin: 10px 0 0; padding: 0 0 0 18px; border-left: 2px solid #1e40af; }}
.timeline-item {{ position: relative; padding: 0 0 16px 20px; }}
.timeline-item::before {{ content: ""; position: absolute; left: -7px; top: 5px; width: 12px; height: 12px; border-radius: 50%; background: var(--accent); border: 2px solid var(--bg); }}
.timeline-time {{ color: var(--accent); font: 11px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace; }}
.timeline-meta {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
.actions {{ margin: 8px 0; padding-left: 20px; color: #c7d5e9; }}
.actions li {{ margin: 6px 0; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ text-align: left; padding: 8px 9px; border-bottom: 1px solid var(--line); vertical-align: top; }}
th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .05em; }}
.score-table {{ font-size: 12px; margin-top: 8px; }}
.section-details {{ margin: 14px 0 4px; }}
.section-details > summary, details > summary {{ cursor: pointer; color: #bae6fd; font-weight: 700; padding: 6px 0; }}
.empty-state {{ text-align: center; padding: 60px 20px; border: 1px dashed var(--line); border-radius: 14px; }}
.footer {{ color: var(--muted); border-top: 1px solid var(--line); margin-top: 30px; padding-top: 16px; font-size: 12px; }}
.hidden {{ display: none !important; }}
@media (max-width: 900px) {{
  .kpis, .metrics {{ grid-template-columns: repeat(2, 1fr); }}
  .grid-two {{ grid-template-columns: 1fr; }}
  .incident-head {{ flex-direction: column; }}
  .badge-stack {{ justify-content: flex-start; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div>
      <div class="eyebrow">SOC / Blue Team · Project 53</div>
      <h1>Intelligent Alert Correlation Dashboard</h1>
      <p class="subtitle">Ranked investigation leads built from normalized, deduplicated,
      ATT&CK-mapped security events. Correlation is not a compromise verdict.</p>
    </div>
    <div class="badge-stack">
      {_badge("Generated " + generated, "confidence")}
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><span>Incidents</span><strong>{result.incident_count}</strong></div>
    <div class="kpi"><span>Events processed</span><strong>{result.events_processed}</strong></div>
    <div class="kpi"><span>Unique events</span><strong>{result.unique_events}</strong></div>
    <div class="kpi"><span>Duplicates suppressed</span><strong>{result.duplicate_events_suppressed}</strong></div>
    <div class="kpi"><span>P1 / P2</span><strong>{p1_count} / {p2_count}</strong></div>
  </section>

  <section class="panel">
    <h2>Detection coverage</h2>
    <p class="muted">Severity mix: {escape(severity_mix)}.
    Top techniques: {escape(top_techniques)}.</p>
  </section>

  <section class="filters">
    <input id="search" type="search" placeholder="Search incident ID, host, user, IP, or ATT&CK technique…">
    <select id="severity-filter"><option value="">All severities</option>{severity_options}</select>
    <select id="priority-filter">
      <option value="">All priorities</option>
      <option value="p1">P1 Critical</option>
      <option value="p2">P2 High</option>
      <option value="p3">P3 Medium</option>
      <option value="p4">P4 Low</option>
    </select>
  </section>

  <main id="incident-list">{incident_cards}</main>
  {duplicate_section}
  {ingestion_rows}

  <footer class="footer">
    {escape(result.disclaimer)} Report schema {escape(result.schema_version)}.
  </footer>
</div>
<script>
const search = document.getElementById("search");
const severity = document.getElementById("severity-filter");
const priority = document.getElementById("priority-filter");
const cards = [...document.querySelectorAll(".incident-card")];
function applyFilters() {{
  const query = search.value.trim().toLowerCase();
  for (const card of cards) {{
    const matchesQuery = !query || card.dataset.search.includes(query);
    const matchesSeverity = !severity.value || card.dataset.severity === severity.value;
    const matchesPriority = !priority.value || card.dataset.priority === priority.value;
    const show = matchesQuery && matchesSeverity && matchesPriority;
    card.classList.toggle("hidden", !show);
  }}
}}
for (const control of [search, severity, priority]) {{
  control.addEventListener("input", applyFilters);
}}
</script>
</body>
</html>
"""


def write_html_dashboard(
    result: CorrelationResult,
    path: Path,
    *,
    ingestion_reports: list[dict[str, Any]] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_html_dashboard(result, ingestion_reports=ingestion_reports),
        encoding="utf-8",
    )
    return path
