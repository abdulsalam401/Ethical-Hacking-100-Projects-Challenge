from __future__ import annotations

import json

from correngine.correlation import CorrelationEngine
from correngine.reporting import render_html_dashboard, write_html_dashboard, write_json_report


def test_json_report_contains_incidents_and_ingestion(tmp_path, load_events):
    result = CorrelationEngine().correlate(load_events("01_failed_then_success.jsonl"))
    path = write_json_report(
        result,
        tmp_path / "reports" / "incidents.json",
        ingestion_reports=[{"source_file": "sample", "accepted": 6, "quarantined": 0}],
    )
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["report_type"] == "soc_incident_correlation"
    assert payload["incident_count"] == 1
    assert payload["incidents"][0]["rule_id"] == "brute_force_then_success"
    assert payload["ingestion_reports"][0]["accepted"] == 6


def test_html_dashboard_contains_timeline_and_scores(tmp_path, load_events):
    result = CorrelationEngine().correlate(load_events("03_malware_then_beacon.jsonl"))
    html = render_html_dashboard(result)
    assert "Intelligent Alert Correlation Dashboard" in html
    assert "Malware Detection Followed by Suspicious Outbound Activity" in html
    assert "P1 Critical" in html
    assert "Incident timeline" in html
    assert "T1204" in html
    assert "Recommended investigation steps" in html

    path = write_html_dashboard(result, tmp_path / "dashboard.html")
    assert path.exists()
    assert path.read_text(encoding="utf-8") == html


def test_html_escapes_untrusted_entity_text(load_events):
    events = load_events("01_failed_then_success.jsonl")
    for event in events:
        event.host = '<script>alert("x")</script>'
    result = CorrelationEngine().correlate(events)
    html = render_html_dashboard(result)
    assert '<script>alert("x")</script>' not in html
    assert "&lt;script&gt;" in html
