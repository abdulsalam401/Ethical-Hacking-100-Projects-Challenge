from __future__ import annotations

import json

from click.testing import CliRunner

from correngine.cli import main


def test_cli_correlate_writes_json_and_html(samples_dir, tmp_path, tmp_quarantine):
    json_out = tmp_path / "incidents.json"
    html_out = tmp_path / "dashboard.html"
    result = CliRunner().invoke(
        main,
        [
            "correlate",
            str(samples_dir / "01_failed_then_success.jsonl"),
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
        ],
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["incident_count"] == 1
    assert payload["incidents"][0]["rule_id"] == "brute_force_then_success"
    assert json_out.exists()
    assert html_out.exists()
    assert "Failed Logons Followed by Successful Authentication" in html_out.read_text()


def test_cli_correlate_reports_duplicates(samples_dir, tmp_quarantine):
    result = CliRunner().invoke(
        main,
        ["correlate", str(samples_dir / "09_duplicate_alerts.jsonl")],
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["events_processed"] == 8
    assert payload["unique_events"] == 6
    assert payload["duplicate_events_suppressed"] == 2
    assert payload["incident_count"] == 1


def test_cli_correlate_quarantine_exit_code(samples_dir, tmp_quarantine):
    result = CliRunner().invoke(
        main,
        ["correlate", str(samples_dir / "07_malformed.jsonl")],
    )
    assert result.exit_code == 2
    payload = json.loads(result.output)
    assert payload["ingestion_reports"][0]["quarantined"] == 6
