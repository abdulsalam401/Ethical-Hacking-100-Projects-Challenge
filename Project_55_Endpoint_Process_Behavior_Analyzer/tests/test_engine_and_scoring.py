from procguard.config import Allowlist
from procguard.detect.base import Finding
from procguard.detect.engine import Engine
from procguard.schema.enums import FindingType, Severity
from procguard.scoring import score

from .conftest import make_event


def test_scoring_bands(settings):
    assert score([], settings) == (0, Severity.INFO)
    assert score([Finding(FindingType.UNUSUAL_LOCATION, "tmp", {})], settings) == (20, Severity.LOW)
    assert score([Finding(FindingType.POWERSHELL_ABUSE, "ps", {})], settings) == (
        35,
        Severity.MEDIUM,
    )
    assert score(
        [
            Finding(FindingType.POWERSHELL_ABUSE, "ps", {}),
            Finding(FindingType.UNUSUAL_LOCATION, "tmp", {}),
        ],
        settings,
    ) == (55, Severity.HIGH)
    assert score(
        [
            Finding(FindingType.MASQUERADING, "m", {}),
            Finding(FindingType.PRIVILEGE_ESCALATION, "p", {}),
            Finding(FindingType.UNUSUAL_LOCATION, "u", {}),
        ],
        settings,
    ) == (95, Severity.CRITICAL)


def test_engine_suppression_and_trusted_user(settings):
    al = Allowlist({"trusted_users": ["svc_monitoring"]})
    engine = Engine({}, settings, al)

    trusted_ev = make_event(user="svc_monitoring", exe_path="/tmp/ok.py")
    burst_1 = make_event(
        event_id="b1",
        event_time="2026-12-10T10:00:00Z",
        pid=10,
        exe_path="C:\\Temp\\drop.exe",
    )
    burst_2 = make_event(
        event_id="b2",
        event_time="2026-12-10T10:02:00Z",
        pid=11,
        exe_path="C:\\Temp\\drop.exe",
    )
    alerts, _ = engine.run([trusted_ev, burst_1, burst_2])
    assert len(alerts) == 1
    assert alerts[0].event_id == "b1"
