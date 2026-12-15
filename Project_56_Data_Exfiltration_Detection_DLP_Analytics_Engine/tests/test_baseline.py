from exfilguard.baseline.builder import EntityBaseline, build_baselines
from exfilguard.baseline.stats import hour_distance, mean_resultant

from .conftest import make_event


def test_circular_stats():
    mean, r = mean_resultant([9.0, 9.5, 10.0, 9.2])
    assert r > 0.98 and 9.0 <= mean <= 10.0
    assert hour_distance(23.0, 1.0) == 2.0


def test_build_and_roundtrip_baselines():
    events = [
        make_event(
            event_time="2026-12-10T10:00:00Z",
            source_type="file_event",
            file_path="C:\\Users\\alice\\Docs\\a.docx",
            file_count=2,
        ),
        make_event(
            event_time="2026-12-10T10:05:00Z",
            source_type="proxy_upload",
            action="post",
            dest_domain="sharepoint.corp.example",
            bytes_out=250_000,
        ),
        make_event(
            event_time="2026-12-10T11:00:00Z",
            source_type="proxy_upload",
            action="post",
            dest_domain="sharepoint.corp.example",
            bytes_out=350_000,
        ),
    ]
    baselines = build_baselines(events)
    ub = baselines["user:alice"]
    assert ub.sample_count == 3
    assert ub.upload_count == 2
    assert ub.mean_upload_bytes == 300_000.0
    assert ub.observed_domains["sharepoint.corp.example"] == 2

    restored = EntityBaseline.from_json("user:alice", ub.to_json())
    assert restored.mean_upload_bytes == 300_000.0
    assert restored.observed_domains["sharepoint.corp.example"] == 2
