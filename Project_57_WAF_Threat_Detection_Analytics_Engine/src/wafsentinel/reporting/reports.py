from __future__ import annotations

import json
from pathlib import Path

from ..correlation.timeline import Campaign
from ..dashboard.html import render_html_dashboard
from ..detection.engine import Alert
from ..mapping.mitre import techniques

ALERT_TEMPLATE = """# WAFSentinel Alert {alert_id}

| Field | Value |
|---|---|
| Time (UTC) | {ts} |
| Source IP | `{src_ip}` |
| Target Application | `{host}` |
| Request | `{method} {uri}` |
| Response Status | `{status}` |
| WAF Action / Rule | `{waf_action}` (`{rule_id}`) |
| Risk Score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Matched Rule Message

{rule_message}

## Findings & Evidence

{findings}

## Recommended SOC Investigation Steps

1. Inspect backend application logs on `{host}` for `{src_ip}` around `{ts}`.
2. Verify whether the request (`{waf_action}`, HTTP `{status}`) reached application logic.
3. If `waf_action` was `allow` or `log`, promote rule `{rule_id}` to `block` in the WAF policy.
4. Correlate `{src_ip}` across proxy, CDN, and authentication logs for follow-on activity.

## Suppressed Duplicates

{suppressed}
"""

CAMPAIGN_TEMPLATE = """# WAFSentinel Source Campaign {campaign_id}

| Field | Value |
|---|---|
| Source IP | `{src_ip}` |
| Window (UTC) | {start_time} → {end_time} |
| Target Apps | `{hosts}` |
| Categories | `{categories}` |
| Blocked / Allowed | {blocked_count} blocked / {allowed_count} allowed or logged |
| Risk Score | **{score}/100** |
| Severity | **{severity}** |
| ATT&CK | {techniques} |

## Chronological Attack Timeline

{timeline}
"""


def render_alert(alert: Alert) -> str:
    ftypes = [f.type for f in alert.findings]
    findings = "\n".join(
        f"- **{f.type.value}** — {f.reason}\n  - evidence: `{f.evidence}`"
        for f in alert.findings
    )
    return ALERT_TEMPLATE.format(
        alert_id=alert.id,
        ts=alert.ts.isoformat(),
        src_ip=alert.src_ip,
        host=alert.host,
        method=alert.method,
        uri=alert.event.uri,
        status=alert.status,
        waf_action=alert.waf_action.value,
        rule_id=alert.event.rule_id or "behavioral",
        score=alert.score,
        severity=alert.severity.value,
        techniques=", ".join(techniques(ftypes)),
        rule_message=(
            alert.event.rule_message
            or "Detected by WAFSentinel behavioral/payload engine."
        ),
        findings=findings,
        suppressed=", ".join(alert.suppressed) or "none",
    )


def render_campaign(camp: Campaign) -> str:
    timeline = "\n".join(
        f"- `{st.timestamp.isoformat()}` | `{st.method} {st.endpoint}` "
        f"[{st.waf_action.value} / {st.status}] — "
        f"**{', '.join(c.value for c in st.categories)}** (score {st.score})"
        for st in camp.timeline
    )
    return CAMPAIGN_TEMPLATE.format(
        campaign_id=camp.id,
        src_ip=camp.src_ip,
        start_time=camp.start_time.isoformat(),
        end_time=camp.end_time.isoformat(),
        hosts=", ".join(camp.hosts),
        categories=", ".join(c.value for c in camp.categories),
        blocked_count=camp.blocked_count,
        allowed_count=camp.allowed_count,
        score=camp.score,
        severity=camp.severity.value,
        techniques=", ".join(techniques(camp.categories)),
        timeline=timeline,
    )


def write_reports(
    alerts: list[Alert],
    campaigns: list[Campaign],
    directory: Path,
    *,
    total_requests: int = 0,
) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for a in alerts:
        p = directory / f"{a.severity.value}-{a.id[:8]}.md"
        p.write_text(render_alert(a), encoding="utf-8")
        paths.append(p)

    for c in campaigns:
        p = directory / f"campaign-{c.severity.value}-{c.id[:8]}.md"
        p.write_text(render_campaign(c), encoding="utf-8")
        paths.append(p)

    json_path = directory / "alerts.json"
    payload = {
        "summary": {
            "total_requests": total_requests,
            "malicious_alerts": len(alerts),
            "campaigns": len(campaigns),
        },
        "campaigns": [
            {**c.to_dict(), "techniques": techniques(c.categories)} for c in campaigns
        ],
        "alerts": [
            {**a.to_dict(), "techniques": techniques([f.type for f in a.findings])} for a in alerts
        ],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    paths.append(json_path)

    html_path = directory / "wafsentinel_dashboard.html"
    html_path.write_text(
        render_html_dashboard(alerts, campaigns, total_requests=total_requests),
        encoding="utf-8",
    )
    paths.append(html_path)
    return paths
