import json

from authguard.ingest.pipeline import ingest_file
from authguard.schema.enums import AuthMethod, AuthResult, SourceType
from authguard.storage import Store


def test_ingest_valid_and_reject_bad(tmp_path):
    store = Store(tmp_path / "t.db")
    path = tmp_path / "e.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "source": "web_idp",
                        "record": {
                            "timestamp": "2026-12-08T10:00:00Z",
                            "user": "j.rivera",
                            "src_ip": "81.2.69.10",
                            "success": True,
                        },
                    }
                ),
                json.dumps({"source": "web_idp", "record": {"user": "x"}}),
                "not json",
            ]
        )
        + "\n"
    )
    report = ingest_file(path, store)
    store.close()
    assert report.accepted == 1 and report.rejected == 2


def test_duplicate_suppressed(tmp_path):
    store = Store(tmp_path / "t.db")
    line = json.dumps(
        {
            "source": "web_idp",
            "record": {
                "timestamp": "2026-12-08T10:00:00Z",
                "user": "j.rivera",
                "src_ip": "81.2.69.10",
                "success": True,
            },
        }
    )
    path = tmp_path / "e.jsonl"
    path.write_text(line + "\n" + line + "\n")
    report = ingest_file(path, store)
    store.close()
    assert report.accepted == 1 and report.duplicates == 1


def test_bad_ip_rejected(tmp_path):
    store = Store(tmp_path / "t.db")
    path = tmp_path / "e.jsonl"
    path.write_text(
        json.dumps(
            {
                "source": "web_idp",
                "record": {
                    "timestamp": "2026-12-08T10:00:00Z",
                    "user": "u",
                    "src_ip": "999.1.1.1",
                    "success": True,
                },
            }
        )
        + "\n"
    )
    report = ingest_file(path, store)
    store.close()
    assert report.rejected == 1


def test_windows_and_ssh_and_csv_ingestion(tmp_path):
    store = Store(tmp_path / "multi.db")

    win_path = tmp_path / "win.json"
    win_path.write_text(
        json.dumps(
            [
                {
                    "source": "windows_security",
                    "record": {
                        "EventID": 4625,
                        "TargetUserName": "CORP\\J.Rivera",
                        "IpAddress": "203.0.113.44",
                        "TimeCreated": "2026-12-08T10:00:00Z",
                        "Computer": "DC-01",
                    },
                },
                {
                    "source": "windows_security",
                    "record": {
                        "EventID": 4624,
                        "TargetUserName": "j.rivera@corp.local",
                        "IpAddress": "81.2.69.10",
                        "TimeCreated": "2026-12-08T10:05:00Z",
                        "AuthenticationPackageName": "Kerberos",
                    },
                },
            ]
        )
    )
    win_rep = ingest_file(win_path, store)
    assert win_rep.accepted == 2

    ssh_log = tmp_path / "auth.log"
    ssh_log.write_text(
        "2026-12-08T10:06:00Z bastion01 sshd[4412]: Accepted publickey for ops "
        "from 10.8.0.5 port 51234 ssh2\n"
        "2026-12-08T10:07:00Z bastion01 sshd[4413]: Failed password for invalid user admin "
        "from 198.51.100.23 port 4444 ssh2\n"
    )
    ssh_rep = ingest_file(ssh_log, store, source=SourceType.SSH_LOG)
    assert ssh_rep.accepted == 2

    csv_path = tmp_path / "idp.csv"
    csv_path.write_text(
        "timestamp,user,src_ip,success,device_id\n"
        "2026-12-08T10:08:00Z,s.novak,89.102.44.7,true,dev-s.novak-01\n"
        "2026-12-08T10:09:00Z,s.novak,89.102.44.7,false,dev-s.novak-01\n"
    )
    csv_rep = ingest_file(csv_path, store, source=SourceType.WEB_IDP)
    assert csv_rep.accepted == 2

    events = store.load_events()
    store.close()
    assert len(events) == 6
    assert events[0].user == "j.rivera" and events[0].result is AuthResult.FAILURE
    assert events[1].method is AuthMethod.KERBEROS
    assert events[2].method is AuthMethod.SSH_KEY
    assert events[5].result is AuthResult.FAILURE
