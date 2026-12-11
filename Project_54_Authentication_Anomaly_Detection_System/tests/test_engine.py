from authguard.baseline.builder import Baseline
from authguard.config import Allowlist
from authguard.detect.engine import Engine
from authguard.geo.geoip import get_resolver
from authguard.schema.enums import Severity

from .conftest import event


def _engine(settings, baseline):
    return Engine(
        {"j.rivera": baseline},
        settings,
        Allowlist({"trusted_cidrs": [], "users": {}}),
        get_resolver(),
        learning_mode=True,
    )


def test_learning_mode_blocks_immature_user(settings):
    engine = _engine(settings, Baseline(user="j.rivera", sample_count=3))
    assert engine.run([event(result="failure")]) == []


def test_learning_mode_allows_volumetric_spray_across_unknown_users(settings):
    engine = Engine({}, settings, Allowlist({}), get_resolver(), learning_mode=True)
    events = [
        event(
            user=f"target{i}",
            src_ip="198.51.100.23",
            result="failure",
            event_time=f"2026-12-08T09:00:{i:02d}Z",
        )
        for i in range(9)
    ]
    alerts = engine.run(events)
    assert len(alerts) == 1
    assert alerts[0].findings[0].type.value == "password_spray"


def test_alert_generated_and_scored(settings, mature_baseline):
    engine = _engine(settings, mature_baseline)
    events = [event(result="failure", event_time="2026-12-08T10:00:00Z") for _ in range(6)]
    events.append(event(event_time="2026-12-08T10:00:30Z", device_id="new"))
    alerts = engine.run(events)
    assert alerts and alerts[-1].score >= settings.severity_bands["medium"]
    assert alerts[-1].severity in {Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}


def test_fully_trusted_user_skipped(settings, mature_baseline):
    al = Allowlist({"trusted_cidrs": [], "users": {"j.rivera": {"always_trusted": True}}})
    engine = Engine({"j.rivera": mature_baseline}, settings, al, get_resolver())
    assert engine.run([event(device_id="x")]) == []


def test_suppression_caps_repeat_alerts(settings, mature_baseline):
    engine = _engine(settings, mature_baseline)
    events = [event(event_time=f"2026-12-08T03:{m:02d}:00Z") for m in range(0, 30, 5)]
    alerts = engine.run(events)
    assert len(alerts) == 1
    # After the 30-minute suppression window expires, a new alert is emitted
    later = engine.run([event(event_time="2026-12-08T03:35:00Z")])
    assert len(later) == 1
