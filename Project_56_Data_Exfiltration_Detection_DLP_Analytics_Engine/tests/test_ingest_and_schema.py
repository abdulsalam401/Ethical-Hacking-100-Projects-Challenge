import json

from exfilguard.ingest.pipeline import ingest_file
from exfilguard.schema.enums import SensitivityLevel, SourceType
from exfilguard.storage import Store


def test_ingest_all_six_telemetry_types(tmp_path):
    store = Store(tmp_path / "all.db")
    path = tmp_path / "telemetry.json"
    path.write_text(
        json.dumps(
            [
                {
                    "source": "file_event",
                    "record": {
                        "timestamp": "2026-12-14T10:00:00Z",
                        "user": "CORP\\Alice",
                        "host": "WS-01",
                        "action": "copy",
                        "file_path": "C:\\Finance\\q4.xlsx",
                        "dest_path": "C:\\Temp\\q4.xlsx",
                        "file_size": 4096,
                        "sensitivity": "confidential",
                        "content_tags": ["Financial", "PII"],
                    },
                },
                {
                    "source": "archive_event",
                    "record": {
                        "timestamp": "2026-12-14T10:01:00Z",
                        "user": "alice@corp.local",
                        "host": "ws-01",
                        "archive_path": "C:\\Temp\\pack.zip",
                        "archive_size": 1000000,
                        "source_files": ["a.xlsx", "b.xlsx"],
                        "compression_tool": "zip",
                    },
                },
                {
                    "source": "usb_event",
                    "record": {
                        "timestamp": "2026-12-14T10:02:00Z",
                        "user": "alice",
                        "host": "ws-01",
                        "action": "copy",
                        "device_id": "USB-1",
                        "volume_label": "CORP_USB",
                        "file_path": "C:\\Temp\\pack.zip",
                        "file_size": 1000000,
                    },
                },
                {
                    "source": "proxy_upload",
                    "record": {
                        "timestamp": "2026-12-14T10:03:00Z",
                        "user": "alice",
                        "host": "ws-01",
                        "url": "https://upload.bad.example/api",
                        "bytes_out": 2000000,
                    },
                },
                {
                    "source": "cloud_upload",
                    "record": {
                        "timestamp": "2026-12-14T10:04:00Z",
                        "user": "alice",
                        "host": "ws-01",
                        "provider": "mega",
                        "dest_domain": "mega.nz",
                        "bytes_out": 3000000,
                        "approved_tenant": False,
                    },
                },
                {
                    "source": "dns_query",
                    "record": {
                        "timestamp": "2026-12-14T10:05:00Z",
                        "user": "alice",
                        "host": "ws-01",
                        "query_domain": "x9k4m2p8q7z1a5w3n6r8t0v2c4b9y7.tun.example",
                    },
                },
            ]
        )
    )
    rep = ingest_file(path, store)
    events = store.load_events()
    store.close()

    assert rep.accepted == 6 and rep.rejected == 0
    assert events[0].user == "alice" and events[0].host == "ws-01"
    assert events[0].sensitivity is SensitivityLevel.CONFIDENTIAL
    assert events[0].content_tags == ["financial", "pii"]
    assert events[1].file_count == 2
    assert events[3].dest_domain == "upload.bad.example"
    assert events[5].source_type is SourceType.DNS_QUERY
    assert (events[5].dns_entropy or 0) > 3.5


def test_dedup_and_rejections(tmp_path):
    store = Store(tmp_path / "err.db")
    p = tmp_path / "bad.jsonl"
    valid = json.dumps(
        {
            "source": "proxy_upload",
            "record": {
                "timestamp": "2026-12-14T10:00:00Z",
                "user": "bob",
                "host": "ws-02",
                "dest_domain": "example.com",
                "bytes_out": 100,
            },
        }
    )
    p.write_text(
        "\n".join(
            [
                valid,
                valid,
                "not json",
                json.dumps({"source": "file_event", "record": {"action": "bad"}}),
                json.dumps({"record": {"user": "x"}}),
            ]
        )
        + "\n"
    )
    rep = ingest_file(p, store)
    store.close()
    assert rep.accepted == 1 and rep.duplicates == 1 and rep.rejected == 3
