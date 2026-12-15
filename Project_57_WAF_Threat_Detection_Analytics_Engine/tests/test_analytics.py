from wafsentinel.analytics.baseline import AppBaseline, build_baselines

from .conftest import make_event


def test_build_and_roundtrip_baselines():
    events = [
        make_event(
            event_time="2026-12-14T10:00:00Z",
            src_ip="198.51.100.10",
            method="GET",
            uri="/api/v1/orders",
            host="api.corp.example",
            status=200,
        ),
        make_event(
            event_time="2026-12-14T10:02:00Z",
            src_ip="198.51.100.10",
            method="POST",
            uri="/api/v1/orders",
            host="api.corp.example",
            status=201,
        ),
    ]
    baselines = build_baselines(events)
    app_b = baselines["app:api.corp.example"]
    assert app_b.sample_count == 2
    assert app_b.endpoint_methods["/api/v1/orders"] == {"GET", "POST"}
    assert app_b.status_distribution["200"] == 1

    restored = AppBaseline.from_json("app:api.corp.example", app_b.to_json())
    assert restored.endpoint_methods["/api/v1/orders"] == {"GET", "POST"}
