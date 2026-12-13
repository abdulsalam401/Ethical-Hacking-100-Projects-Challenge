from procguard.tree.builder import build_process_forest

from .conftest import make_event


def test_process_tree_guid_reconstruction_and_ascii():
    p1 = make_event(
        event_id="e1",
        event_time="2026-12-10T10:00:00Z",
        pid=100,
        ppid=50,
        process_guid="guid-1",
        exe_path="C:\\Program Files\\Office\\WINWORD.EXE",
    )
    p2 = make_event(
        event_id="e2",
        event_time="2026-12-10T10:00:02Z",
        pid=200,
        ppid=100,
        process_guid="guid-2",
        parent_guid="guid-1",
        exe_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        parent_exe="C:\\Program Files\\Office\\WINWORD.EXE",
    )
    p3 = make_event(
        event_id="e3",
        event_time="2026-12-10T10:00:04Z",
        pid=300,
        ppid=200,
        process_guid="guid-3",
        parent_guid="guid-2",
        exe_path="C:\\Windows\\System32\\whoami.exe",
        parent_exe="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    )
    forest = build_process_forest([p3, p1, p2])
    assert len(forest.roots) == 1
    assert [n.event.exe_name for n in forest.ancestors("e3")] == ["winword.exe", "powershell.exe"]
    assert [n.event.exe_name for n in forest.descendants("e1")] == ["powershell.exe", "whoami.exe"]
    ascii_tree = forest.render_ascii(forest.root_of("e3"), highlight_event_id="e3")
    assert "winword.exe" in ascii_tree and "<-- [TRIGGER]" in ascii_tree
    tree_dict = forest.to_dict(forest.root_of("e3"), highlight_event_id="e3")
    assert tree_dict["children"][0]["children"][0]["highlighted"] is True


def test_pid_reuse_isolated_by_parent_name():
    old = make_event(
        event_id="old",
        event_time="2026-12-10T09:00:00Z",
        pid=500,
        ppid=1,
        process_guid="g-old",
        exe_path="/usr/sbin/cron",
    )
    child = make_event(
        event_id="child",
        event_time="2026-12-10T10:00:00Z",
        pid=600,
        ppid=500,
        process_guid="g-child",
        exe_path="/bin/sh",
        parent_exe="/usr/sbin/nginx",
    )
    forest = build_process_forest([old, child])
    assert forest.ancestors("child") == []
