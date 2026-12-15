from datetime import UTC, datetime, timedelta

from exfilguard.correlate.engine import correlate_alerts
from exfilguard.detect.engine import Engine
from exfilguard.schema.enums import ExfilStage, FindingType, Severity

from .conftest import make_event


def test_correlation_and_suppression(settings, allowlist):
    t0 = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    events = [
        make_event(
            event_time=t0,
            source_type="file_event",
            action="access",
            file_path="C:\\Fin\\a.xlsx",
            file_count=30,
            sensitivity="confidential",
        ),
        make_event(
            event_time=t0 + timedelta(minutes=2),
            source_type="file_event",
            action="copy",
            dest_path="C:\\Users\\alice\\Temp\\stage\\a.xlsx",
            file_count=6,
            sensitivity="confidential",
        ),
        make_event(
            event_time=t0 + timedelta(minutes=4),
            source_type="archive_event",
            action="archive",
            file_path="C:\\Users\\alice\\Temp\\stage\\pack.zip",
            file_size=15_000_000,
            file_count=6,
            sensitivity="confidential",
        ),
        make_event(
            event_time=t0 + timedelta(minutes=6),
            source_type="cloud_upload",
            action="upload",
            dest_domain="anonfiles.com",
            file_path="C:\\Users\\alice\\Temp\\stage\\pack.zip",
            bytes_out=15_000_000,
            sensitivity="confidential",
            approved_tenant=False,
        ),
        # Repeat upload 1 minute later should be suppressed within window
        make_event(
            event_time=t0 + timedelta(minutes=7),
            source_type="cloud_upload",
            action="upload",
            dest_domain="anonfiles.com",
            file_path="C:\\Users\\alice\\Temp\\stage\\pack2.zip",
            bytes_out=15_000_000,
            sensitivity="confidential",
            approved_tenant=False,
        ),
    ]
    alerts = Engine({}, settings, allowlist).run(events)
    assert len(alerts) == 4

    incidents = correlate_alerts(alerts, settings)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity is Severity.CRITICAL
    assert inc.stages == [
        ExfilStage.COLLECTION,
        ExfilStage.STAGING,
        ExfilStage.ARCHIVE,
        ExfilStage.TRANSFER,
    ]
    assert FindingType.MULTI_STAGE_EXFILTRATION in inc.finding_types
    assert inc.estimated_bytes >= 15_000_000
