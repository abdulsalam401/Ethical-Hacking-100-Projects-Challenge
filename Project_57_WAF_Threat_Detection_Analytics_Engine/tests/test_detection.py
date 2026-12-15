from datetime import UTC, datetime, timedelta

from wafsentinel.analytics.baseline import AppBaseline
from wafsentinel.detection import detectors
from wafsentinel.schema.enums import FindingType

from .conftest import make_ctx, make_event


def test_all_payload_detectors(settings, allowlist):
    sqli = make_event(uri="/products?id=1' OR '1'='1--")
    f_sqli = detectors.sql_injection(make_ctx(sqli, settings, allowlist))
    assert f_sqli.type is FindingType.SQL_INJECTION

    xss_ev = make_event(uri="/search", body="q=<script>alert(1)</script>")
    assert detectors.xss(make_ctx(xss_ev, settings, allowlist)).type is FindingType.XSS

    trav = make_event(uri="/dl?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd")
    f_trav = detectors.path_traversal(make_ctx(trav, settings, allowlist))
    assert f_trav.type is FindingType.PATH_TRAVERSAL

    rfi = make_event(uri="/render?page=http://bad.example/shell.txt")
    assert (
        detectors.remote_file_inclusion(make_ctx(rfi, settings, allowlist)).type
        is FindingType.REMOTE_FILE_INCLUSION
    )

    ssrf_ev = make_event(uri="/preview?url=http://169.254.169.254/latest/meta-data/")
    assert detectors.ssrf(make_ctx(ssrf_ev, settings, allowlist)).type is FindingType.SSRF

    cmd = make_event(uri="/ping", body="host=1.1.1.1; cat /etc/passwd")
    assert (
        detectors.command_injection(make_ctx(cmd, settings, allowlist)).type
        is FindingType.COMMAND_INJECTION
    )

    proto = make_event(
        method="TRACK",
        uri="/echo%0d%0aSet-Cookie:a=1",
        headers={"content-length": "5", "transfer-encoding": "chunked"},
    )
    assert (
        detectors.http_protocol_abuse(make_ctx(proto, settings, allowlist)).type
        is FindingType.HTTP_PROTOCOL_ABUSE
    )


def test_api_abuse_and_scanner_and_legit_traffic(settings, allowlist):
    base = AppBaseline(
        entity_key="app:api.corp.example",
        sample_count=30,
        endpoint_methods={"/api/v1/users/profile": {"GET", "PUT"}},
    )
    bad_method = make_event(
        method="DELETE", uri="/api/v1/users/profile", host="api.corp.example"
    )
    assert (
        detectors.api_abuse(make_ctx(bad_method, settings, allowlist, app_baseline=base)).type
        is FindingType.API_ABUSE
    )

    scan = make_event(uri="/.env", status=404, user_agent="sqlmap/1.8")
    f_scan = detectors.scanner_activity(make_ctx(scan, settings, allowlist))
    assert f_scan.type is FindingType.SCANNER_ACTIVITY

    # Legitimate English prose on docs endpoint must not trigger SQLi
    legit_prose = make_event(
        method="POST",
        uri="/api/v1/docs/render",
        body="Please select items from union catalog and drop off",
    )
    assert detectors.sql_injection(make_ctx(legit_prose, settings, allowlist)) is None

    # Approved external domain on webhook must not trigger RFI or SSRF
    legit_hook = make_event(
        method="POST",
        uri="/api/v1/webhooks/callback?url=https://docs.corp.example/guide",
    )
    assert detectors.remote_file_inclusion(make_ctx(legit_hook, settings, allowlist)) is None
    assert detectors.ssrf(make_ctx(legit_hook, settings, allowlist)) is None

    # Burst rate check
    ctx_burst = make_ctx(make_event(), settings, allowlist)
    t0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    for i in range(settings.api_burst_min_requests):
        ctx_burst.ip_state.requests.append(t0 - timedelta(seconds=i))
    assert detectors.api_abuse(ctx_burst).type is FindingType.API_ABUSE
