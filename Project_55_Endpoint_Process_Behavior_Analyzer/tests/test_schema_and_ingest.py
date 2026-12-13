import json

from procguard.ingest.pipeline import ingest_file
from procguard.schema.enums import IntegrityLevel, OSPlatform, SourceType
from procguard.storage import Store


def test_sysmon_and_generic_json_ingestion(tmp_path):
    store = Store(tmp_path / "sysmon.db")
    path = tmp_path / "events.json"
    path.write_text(
        json.dumps(
            [
                {
                    "source": "sysmon_e1",
                    "record": {
                        "EventID": 1,
                        "UtcTime": "2026-12-10T10:00:00Z",
                        "Computer": "WS-FIN-01",
                        "User": "CORP\\Alice",
                        "ProcessId": 4820,
                        "ParentProcessId": 4100,
                        "ProcessGuid": "g-2",
                        "ParentProcessGuid": "g-1",
                        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "CommandLine": "powershell.exe -NoLogo",
                        "ParentImage": "C:\\Windows\\explorer.exe",
                        "IntegrityLevel": "High",
                        "Hashes": "MD5=1234,SHA256=ABCDEF",
                    },
                },
                {
                    "source": "json_generic",
                    "record": {
                        "timestamp": "2026-12-10T10:01:00Z",
                        "host": "app-srv-01",
                        "user": "ops",
                        "pid": 300,
                        "ppid": 1,
                        "exe_path": "/usr/bin/python3",
                        "cmdline": "python3 app.py",
                    },
                },
            ]
        )
    )
    report = ingest_file(path, store)
    events = store.load_events()
    store.close()
    assert report.accepted == 2 and report.rejected == 0
    assert events[0].os is OSPlatform.WINDOWS
    assert events[0].integrity_level is IntegrityLevel.HIGH
    assert events[0].sha256 == "abcdef"
    assert events[1].os is OSPlatform.LINUX
    assert events[1].exe_name == "python3"


def test_raw_linux_auditd_ingestion_and_dedup(tmp_path):
    store = Store(tmp_path / "audit.db")
    log_file = tmp_path / "audit.log"
    log_file.write_text(
        'type=SYSCALL msg=audit(1765360800.123:101): arch=c000003e syscall=59 success=yes '
        'ppid=2100 pid=2200 uid=0 comm="python3" exe="/usr/bin/python3"\n'
        'type=EXECVE msg=audit(1765360800.123:101): argc=2 a0="python3" a1="/tmp/check.py"\n'
        'type=CWD msg=audit(1765360800.123:101): cwd="/tmp"\n'
        "not a valid auditd line\n"
    )
    rep1 = ingest_file(log_file, store, source=SourceType.LINUX_AUDITD)
    rep2 = ingest_file(log_file, store, source=SourceType.LINUX_AUDITD)
    events = store.load_events()
    store.close()
    assert rep1.accepted == 1 and rep1.rejected == 1
    assert rep2.accepted == 0 and rep2.duplicates == 1
    assert events[0].user == "root"
    assert events[0].integrity_level is IntegrityLevel.ROOT
    assert events[0].cmdline == "python3 /tmp/check.py"


def test_reject_invalid_jsonl_and_unmapped_sysmon(tmp_path):
    store = Store(tmp_path / "bad.db")
    path = tmp_path / "bad.jsonl"
    path.write_text(
        "\n".join(
            [
                "not json",
                json.dumps({"source": "sysmon_e1", "record": {"EventID": 3}}),
                json.dumps({"record": {"pid": 1}}),
            ]
        )
        + "\n"
    )
    report = ingest_file(path, store)
    store.close()
    assert report.accepted == 0 and report.rejected == 3
