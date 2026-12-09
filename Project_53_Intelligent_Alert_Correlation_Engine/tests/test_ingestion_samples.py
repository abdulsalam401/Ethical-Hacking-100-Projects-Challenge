from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from correngine.cli import main
from correngine.ingestion.pipeline import IngestionPipeline


@pytest.mark.integration
@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("01_failed_then_success.jsonl", 6),
        ("02_repeated_hostile_ip.jsonl", 5),
        ("03_malware_then_beacon.jsonl", 5),
        ("04_privilege_chain.jsonl", 4),
        ("05_persistent_activity.jsonl", 5),
        ("06_benign_noise.jsonl", 5),
        ("08_siem_export.jsonl", 2),
    ],
)
def test_sample_files_ingest_cleanly(filename, expected, samples_dir, tmp_quarantine):
    report, events = IngestionPipeline().ingest_file(samples_dir / filename)
    assert report.accepted == expected
    assert report.quarantined == 0
    assert len(events) == expected


@pytest.mark.integration
def test_malformed_sample_counts(samples_dir, tmp_quarantine):
    report, events = IngestionPipeline().ingest_file(samples_dir / "07_malformed.jsonl")
    assert report.accepted == 1
    assert report.quarantined == 6
    assert len(events) == 1


def test_cli_malformed_exit_code_and_json(samples_dir, tmp_quarantine):
    result = CliRunner().invoke(main, ["ingest", str(samples_dir / "07_malformed.jsonl")])
    assert result.exit_code == 2
    payload = json.loads(result.output)
    assert payload[0]["accepted"] == 1
    assert payload[0]["quarantined"] == 6


def test_cli_combined_output(samples_dir, tmp_path, tmp_quarantine):
    out = tmp_path / "normalized" / "combined.jsonl"
    result = CliRunner().invoke(
        main,
        [
            "ingest",
            str(samples_dir / "02_repeated_hostile_ip.jsonl"),
            str(samples_dir / "03_malware_then_beacon.jsonl"),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0
    assert len(out.read_text(encoding="utf-8").splitlines()) == 10
    reports = json.loads(result.output)
    assert [r["accepted"] for r in reports] == [5, 5]
