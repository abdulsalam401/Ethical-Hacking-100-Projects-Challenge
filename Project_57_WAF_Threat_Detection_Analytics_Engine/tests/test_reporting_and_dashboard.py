import json
from datetime import UTC, datetime

from wafsentinel.correlation.timeline import build_campaigns
from wafsentinel.detection.base import Finding
from wafsentinel.detection.engine import Alert
from wafsentinel.reporting.reports import write_reports
from wafsentinel.schema.enums import FindingType, Severity, WafAction

from .conftest import make_event


def test_json_markdown_and_dashboard_reports(tmp_path):
    t0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    ev1 = make_event(
        event_time=t0,
        src_ip="198.51.100.77",
        uri="/products?id=1' OR '1'='1--",
        waf_action="block",
        status=403,
        rule_id="942100",
    )
    ev2 = make_event(
        event_time=t0.replace(minute=5),
        src_ip="198.51.100.77",
        uri="/api/v1/tools/ping",
        waf_action="allow",
        status=200,
    )
    a1 = Alert(
        id="a1111111-0000-0000-0000-000000000000",
        ts=ev1.event_time,
        src_ip=ev1.src_ip,
        host=ev1.host,
        method=ev1.method,
        endpoint=ev1.endpoint,
        waf_action=WafAction.BLOCK,
        status=403,
        event_id=ev1.event_id,
        score=34,
        severity=Severity.MEDIUM,
        findings=[Finding(FindingType.SQL_INJECTION, "SQLi blocked", {"rule": "942100"})],
        event=ev1,
    )
    a2 = Alert(
        id="a2222222-0000-0000-0000-000000000000",
        ts=ev2.event_time,
        src_ip=ev2.src_ip,
        host=ev2.host,
        method=ev2.method,
        endpoint=ev2.endpoint,
        waf_action=WafAction.ALLOW,
        status=200,
        event_id=ev2.event_id,
        score=55,
        severity=Severity.HIGH,
        findings=[Finding(FindingType.COMMAND_INJECTION, "cmd injection", {})],
        event=ev2,
    )
    from wafsentinel.config import Settings

    camps = build_campaigns([a1, a2], Settings.load())
    paths = write_reports([a1, a2], camps, tmp_path, total_requests=50)
    names = {p.name for p in paths}
    assert "alerts.json" in names
    assert "wafsentinel_dashboard.html" in names
    assert "medium-a1111111.md" in names
    assert f"campaign-{camps[0].severity.value}-{camps[0].id[:8]}.md" in names

    data = json.loads((tmp_path / "alerts.json").read_text())
    assert data["summary"]["total_requests"] == 50
    assert data["summary"]["campaigns"] == 1
    html_text = (tmp_path / "wafsentinel_dashboard.html").read_text()
    assert "WAFSentinel" in html_text and "198.51.100.77" in html_text
