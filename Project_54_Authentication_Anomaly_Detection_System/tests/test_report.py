from datetime import UTC, datetime

from authguard.detect.base import Finding
from authguard.detect.engine import Alert
from authguard.report import render, write_reports
from authguard.schema.enums import FindingType, Severity

from .conftest import event


def test_report_contains_key_fields(tmp_path):
    alert = Alert(
        id="a1234567-0000-0000-0000-000000000000",
        ts=datetime(2026, 12, 8, 10, 0, tzinfo=UTC),
        user="j.rivera",
        src_ip="203.0.113.44",
        event_id="e1",
        score=55,
        severity=Severity.HIGH,
        findings=[Finding(FindingType.BRUTE_FORCE, "7 failures", {"failures": 7})],
        event=event(),
    )
    text = render(alert)
    assert "T1110.001" in text and "55/100" in text and "j.rivera" in text

    paths = write_reports([alert], tmp_path)
    names = {p.name for p in paths}
    assert f"high-{alert.id[:8]}.md" in names
    assert "alerts.json" in names
    assert "authguard_dashboard.html" in names
    assert "AuthGuard" in (tmp_path / "authguard_dashboard.html").read_text()
