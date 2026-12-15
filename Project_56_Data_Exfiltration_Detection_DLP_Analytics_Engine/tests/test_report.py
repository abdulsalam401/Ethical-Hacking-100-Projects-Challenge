import json
from datetime import UTC, datetime

from exfilguard.correlate.engine import Incident, TimelineStep
from exfilguard.detect.base import Finding
from exfilguard.detect.engine import Alert
from exfilguard.report import write_reports
from exfilguard.schema.enums import ExfilStage, FindingType, Severity

from .conftest import make_event


def test_reports_json_md_and_html(tmp_path):
    ts = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    ev = make_event(
        event_time=ts,
        source_type="cloud_upload",
        action="upload",
        dest_domain="mega.nz",
        bytes_out=12_582_912,
        sensitivity="confidential",
    )
    alert = Alert(
        id="a1111111-0000-0000-0000-000000000000",
        ts=ts,
        user="frank",
        host="ws-legal-01",
        event_id=ev.event_id,
        score=65,
        severity=Severity.HIGH,
        estimated_bytes=12_582_912,
        findings=[
            Finding(FindingType.CLOUD_STORAGE_MISUSE, "upload to mega.nz", {}, 12_582_912),
            Finding(FindingType.SENSITIVE_DATA_MOVEMENT, "confidential move", {}, 12_582_912),
        ],
        event=ev,
    )
    inc = Incident(
        id="i1111111-0000-0000-0000-000000000000",
        user="frank",
        host="ws-legal-01",
        start_time=ts,
        end_time=ts,
        stages=[ExfilStage.COLLECTION, ExfilStage.TRANSFER],
        finding_types=[FindingType.CLOUD_STORAGE_MISUSE, FindingType.MULTI_STAGE_EXFILTRATION],
        timeline=[
            TimelineStep(
                ts, ExfilStage.TRANSFER, FindingType.CLOUD_STORAGE_MISUSE, "upload", 12_582_912
            )
        ],
        estimated_bytes=12_582_912,
        score=85,
        severity=Severity.CRITICAL,
        destinations=["mega.nz"],
        explanation="Correlated cloud exfiltration.",
    )

    paths = write_reports([alert], [inc], tmp_path, total_events=20)
    names = {p.name for p in paths}
    assert "high-a1111111.md" in names
    assert "incident-critical-i1111111.md" in names
    assert "alerts.json" in names
    assert "exfilguard_dashboard.html" in names

    exported = json.loads((tmp_path / "alerts.json").read_text())
    assert exported["summary"]["total_incidents"] == 1
    assert "T1567.002" in exported["alerts"][0]["techniques"]
    html_text = (tmp_path / "exfilguard_dashboard.html").read_text()
    assert "ExfilGuard" in html_text and "mega.nz" in html_text
