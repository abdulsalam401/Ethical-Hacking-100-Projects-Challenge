from __future__ import annotations

import json

from correngine.ingestion.pipeline import IngestionPipeline


def write(tmp_path, name, lines):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n")
    return path


def test_valid_sample_ingests(tmp_path, tmp_quarantine, samples_dir):
    report, events = IngestionPipeline().ingest_file(samples_dir / "01_failed_then_success.jsonl")
    assert report.accepted == 6
    assert report.quarantined == 0
    assert events[0].action == "logon_failure"


def test_malformed_sample_quarantines_and_continues(tmp_path, tmp_quarantine, samples_dir):
    report, events = IngestionPipeline().ingest_file(samples_dir / "07_malformed.jsonl")
    assert report.accepted == 1
    assert report.quarantined == 6
    assert report.quarantine_file
    assert report.errors_by_reason
    assert len(events) == 1
    assert report.quarantine_file.endswith(".jsonl")


def test_quarantine_records_reason_and_raw_line(tmp_path, tmp_quarantine, samples_dir):
    report, _ = IngestionPipeline().ingest_file(samples_dir / "07_malformed.jsonl")
    lines = [json.loads(line) for line in open(report.quarantine_file, encoding="utf-8")]
    assert len(lines) == 6
    assert all({"reason", "raw", "line_number", "source_file"} <= line.keys() for line in lines)
    assert any("EventID" in line["reason"] or "9999" in line["reason"] for line in lines)


def test_duplicates_suppressed(tmp_path, tmp_quarantine):
    line = json.dumps(
        {
            "source": "windows_security",
            "record": {
                "EventID": 4625,
                "TimeCreated": "2026-12-08T03:14:02Z",
                "Computer": "ws-fin-014.corp.local",
                "Channel": "Security",
                "TargetUserName": "j.rivera",
                "IpAddress": "203.0.113.44",
            },
        }
    )
    report, events = IngestionPipeline().ingest_file(write(tmp_path, "d.jsonl", [line, line]))
    assert report.accepted == 1
    assert report.duplicates == 1
    assert len(events) == 1


def test_dedupe_spans_multiple_files(tmp_path, tmp_quarantine):
    line = json.dumps(
        {
            "source": "windows_security",
            "record": {
                "EventID": 4625,
                "TimeCreated": "2026-12-08T03:14:02Z",
                "Computer": "ws-fin-014.corp.local",
                "Channel": "Security",
                "TargetUserName": "j.rivera",
                "IpAddress": "203.0.113.44",
            },
        }
    )
    first = write(tmp_path, "first.jsonl", [line])
    second = write(tmp_path, "second.jsonl", [line])
    pipeline = IngestionPipeline()
    first_report, _ = pipeline.ingest_file(first)
    second_report, second_events = pipeline.ingest_file(second)
    assert first_report.accepted == 1
    assert second_report.accepted == 0
    assert second_report.duplicates == 1
    assert second_events == []


def test_no_dedupe_keeps_both(tmp_path, tmp_quarantine):
    line = json.dumps(
        {
            "source": "auth_log",
            "record": {
                "timestamp": "2026-12-08T08:12:44Z",
                "sensor": "vpn-gw-01",
                "host": "vpn-gw-01.corp.local",
                "service": "sshd",
                "user": "d.almeida",
                "src_ip": "203.0.113.9",
                "status": "success",
            },
        }
    )
    report, _ = IngestionPipeline(dedupe=False).ingest_file(
        write(tmp_path, "d.jsonl", [line, line])
    )
    assert report.accepted == 2


def test_json_array_input_supported(tmp_path, tmp_quarantine):
    payload = [
        {
            "source": "auth_log",
            "record": {
                "timestamp": "2026-12-08T08:12:44Z",
                "sensor": "vpn-gw-01",
                "host": "vpn-gw-01.corp.local",
                "service": "sshd",
                "user": "d.almeida",
                "src_ip": "203.0.113.9",
                "status": "success",
            },
        }
    ]
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(payload))
    report, events = IngestionPipeline().ingest_file(path)
    assert report.accepted == 1
    assert events[0].host == "vpn-gw-01.corp.local"


def test_unknown_source_quarantined(tmp_path, tmp_quarantine):
    report, _ = IngestionPipeline().ingest_file(
        write(tmp_path, "u.jsonl", [json.dumps({"source": "firewall_x", "record": {"a": 1}})])
    )
    assert report.quarantined == 1


def test_source_override(tmp_path, tmp_quarantine):
    line = json.dumps(
        {
            "record": {
                "timestamp": "2026-12-08T08:12:44Z",
                "sensor": "vpn-gw-01",
                "host": "vpn-gw-01.corp.local",
                "service": "sshd",
                "user": "d.almeida",
                "src_ip": "203.0.113.9",
                "status": "success",
            }
        }
    )
    from correngine.schema.enums import SourceType

    report, _ = IngestionPipeline().ingest_file(
        write(tmp_path, "o.jsonl", [line]), source_override=SourceType.AUTH_LOG
    )
    assert report.accepted == 1


def test_asset_criticality_applied(tmp_path, tmp_quarantine, samples_dir):
    _, events = IngestionPipeline().ingest_file(samples_dir / "04_privilege_chain.jsonl")
    assert all(e.asset_criticality.value == "critical" for e in events)


def test_out_file_written(tmp_path, tmp_quarantine, samples_dir):
    out = tmp_path / "normalized" / "events.jsonl"
    report, events = IngestionPipeline().ingest_file(
        samples_dir / "01_failed_then_success.jsonl", out=out
    )
    assert report.accepted == 6
    assert len(out.read_text().splitlines()) == 6
    assert len(events) == 6


def test_strict_mode_raises(tmp_path, tmp_quarantine, samples_dir):
    import pytest

    with pytest.raises(RuntimeError):
        IngestionPipeline(strict=True).ingest_file(samples_dir / "07_malformed.jsonl")
