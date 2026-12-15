from datetime import UTC, datetime, timedelta

from wafsentinel.correlation.timeline import build_campaigns
from wafsentinel.detection.engine import Engine
from wafsentinel.schema.enums import FindingType, Severity

from .conftest import make_event


def test_contextual_scoring_blocked_vs_allowed(settings, allowlist):
    t0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    blocked = make_event(
        event_time=t0,
        src_ip="203.0.113.10",
        uri="/products?id=1' OR '1'='1--",
        waf_action="block",
        status=403,
    )
    allowed = make_event(
        event_time=t0 + timedelta(minutes=1),
        src_ip="203.0.113.11",
        uri="/products?id=1' OR '1'='1--",
        waf_action="allow",
        status=200,
    )
    alerts = Engine({}, settings, allowlist).run([blocked, allowed])
    assert len(alerts) == 2
    assert alerts[0].score < alerts[1].score


def test_campaign_correlation_and_suppression(settings, allowlist):
    t0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    ip = "198.51.100.77"
    events = [
        make_event(event_time=t0, src_ip=ip, uri="/products?id=1 UNION SELECT 1,2 FROM users--"),
        # Duplicate SQLi within suppression window should be suppressed
        make_event(
            event_time=t0 + timedelta(minutes=2),
            src_ip=ip,
            uri="/products?id=2 UNION SELECT 3,4 FROM users--",
        ),
        make_event(
            event_time=t0 + timedelta(minutes=3),
            src_ip=ip,
            uri="/search?q=<script>alert(1)</script>",
        ),
        make_event(event_time=t0 + timedelta(minutes=4), src_ip=ip, body="host=1.1.1.1; id"),
    ]
    alerts = Engine({}, settings, allowlist).run(events)
    assert len(alerts) == 3

    campaigns = build_campaigns(alerts, settings)
    assert len(campaigns) == 1
    camp = campaigns[0]
    assert camp.severity is Severity.CRITICAL
    assert set(camp.categories) == {
        FindingType.SQL_INJECTION,
        FindingType.XSS,
        FindingType.COMMAND_INJECTION,
    }
