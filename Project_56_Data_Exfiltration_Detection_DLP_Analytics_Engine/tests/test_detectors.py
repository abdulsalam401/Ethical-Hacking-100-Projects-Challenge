from datetime import UTC, datetime, timedelta

from exfilguard.detect import detectors
from exfilguard.schema.enums import FindingType

from .conftest import make_ctx, make_event

T0 = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)


def test_bulk_collection_and_workspace_allowlist(settings, allowlist):
    ev = make_event(event_time=T0, file_count=30)
    f = detectors.bulk_collection(make_ctx(ev, settings, allowlist))
    assert f is not None and f.type is FindingType.BULK_COLLECTION

    ci_ev = make_event(
        event_time=T0,
        user="ci.runner",
        file_path="/opt/ci/builds/app/mod.py",
        file_count=50,
    )
    assert detectors.bulk_collection(make_ctx(ci_ev, settings, allowlist)) is None


def test_data_staging_and_archive(settings, allowlist):
    ev = make_event(
        event_time=T0,
        action="copy",
        dest_path="C:\\Users\\alice\\Temp\\stage\\a.csv",
        file_count=6,
    )
    f = detectors.data_staging(make_ctx(ev, settings, allowlist))
    assert f is not None and f.type is FindingType.DATA_STAGING

    arch = make_event(
        event_time=T0,
        source_type="archive_event",
        action="archive",
        file_path="/tmp/exfil.7z",
        file_size=12_000_000,
        file_count=10,
    )
    fa = detectors.archive_preparation(make_ctx(arch, settings, allowlist))
    assert fa is not None and fa.type is FindingType.ARCHIVE_PREPARATION


def test_outbound_cloud_usb_and_sensitive(settings, allowlist):
    cloud = make_event(
        event_time=T0,
        source_type="cloud_upload",
        action="upload",
        dest_domain="mega.nz",
        bytes_out=20_000_000,
        sensitivity="confidential",
        content_tags=["pii"],
        approved_tenant=False,
    )
    ctx = make_ctx(cloud, settings, allowlist)
    assert detectors.unusual_outbound_transfer(ctx).type is FindingType.UNUSUAL_OUTBOUND_TRANSFER
    assert detectors.sensitive_data_movement(ctx).type is FindingType.SENSITIVE_DATA_MOVEMENT
    assert detectors.cloud_storage_misuse(ctx).type is FindingType.CLOUD_STORAGE_MISUSE

    usb = make_event(
        event_time=T0,
        source_type="usb_event",
        action="copy",
        device_id="USB-1",
        file_size=5_000_000,
        file_count=4,
        sensitivity="restricted",
    )
    assert (
        detectors.removable_media_copy(make_ctx(usb, settings, allowlist)).type
        is FindingType.REMOVABLE_MEDIA_COPY
    )


def test_dns_tunneling_detection(settings, allowlist):
    dns = make_event(
        event_time=T0,
        source_type="dns_query",
        action="dns_query",
        dest_domain="a9f4k2m8x7q3z1p5r8v2n6c4b9t0w3y7.tunnel.bad.example",
        bytes_out=120,
    )
    f = detectors.unusual_outbound_transfer(make_ctx(dns, settings, allowlist))
    assert f is not None and f.type is FindingType.UNUSUAL_OUTBOUND_TRANSFER


def test_authorized_bulk_admin_silent(settings, allowlist):
    admin_ev = make_event(
        event_time=T0 + timedelta(minutes=1),
        source_type="cloud_upload",
        action="upload",
        user="admin.ops",
        dest_domain="s3-corp-dr.example.com",
        bytes_out=150_000_000,
        sensitivity="confidential",
        approved_tenant=True,
    )
    ctx = make_ctx(admin_ev, settings, allowlist)
    assert detectors.unusual_outbound_transfer(ctx) is None
    assert detectors.sensitive_data_movement(ctx) is None
    assert detectors.cloud_storage_misuse(ctx) is None
