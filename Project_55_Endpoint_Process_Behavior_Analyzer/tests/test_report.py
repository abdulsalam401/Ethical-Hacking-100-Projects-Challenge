import json
from datetime import UTC, datetime

from procguard.detect.base import Finding
from procguard.detect.engine import Alert
from procguard.report import render, write_reports
from procguard.schema.enums import FindingType, Severity

from .conftest import make_event


def test_markdown_json_and_html_reports(tmp_path):
    ev = make_event(
        exe_path="C:\\Users\\Public\\helper.exe",
        cmdline="C:\\Users\\Public\\helper.exe --beacon",
        parent_exe="C:\\Windows\\System32\\cmd.exe",
    )
    alert = Alert(
        id="a1111111-0000-0000-0000-000000000000",
        ts=datetime(2026, 12, 10, 14, 0, tzinfo=UTC),
        host="ws-fin-01",
        user="corp\\alice",
        exe_name="helper.exe",
        pid=5200,
        event_id=ev.event_id,
        score=50,
        severity=Severity.HIGH,
        findings=[
            Finding(FindingType.UNUSUAL_LOCATION, "launched from staging dir", {"dir": "public"})
        ],
        event=ev,
        lineage=["cmd.exe", "helper.exe"],
        process_tree_ascii="[cmd.exe] pid=5100\n└── [helper.exe] pid=5200 <-- [TRIGGER]",
        process_tree={
            "exe_name": "cmd.exe",
            "pid": 5100,
            "user": "corp\\alice",
            "integrity": "medium",
            "cmdline": "cmd.exe",
            "highlighted": False,
            "children": [
                {
                    "exe_name": "helper.exe",
                    "pid": 5200,
                    "user": "corp\\alice",
                    "integrity": "medium",
                    "cmdline": "helper.exe --beacon",
                    "highlighted": True,
                    "children": [],
                }
            ],
        },
    )

    md = render(alert)
    assert "T1204" in md and "50/100" in md and "helper.exe" in md

    paths = write_reports([alert], tmp_path, total_events=10, total_trees=3)
    names = {p.name for p in paths}
    assert "high-a1111111.md" in names
    assert "alerts.json" in names
    assert "procguard_dashboard.html" in names

    exported = json.loads((tmp_path / "alerts.json").read_text())
    assert exported[0]["process_tree"]["children"][0]["highlighted"] is True
    html_text = (tmp_path / "procguard_dashboard.html").read_text()
    assert "ProcGuard" in html_text and "TRIGGER" in html_text
