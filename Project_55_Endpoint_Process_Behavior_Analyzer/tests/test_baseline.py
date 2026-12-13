from procguard.baseline.builder import HostBaseline, build_baselines

from .conftest import make_event


def test_build_and_roundtrip_baseline():
    events = [
        make_event(
            host="ws-01",
            exe_path="C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            parent_exe="C:\\Windows\\explorer.exe",
        ),
        make_event(
            host="ws-01",
            pid=2001,
            exe_path="C:\\Windows\\System32\\cmd.exe",
            parent_exe="C:\\Windows\\explorer.exe",
        ),
    ]
    baselines = build_baselines(events)
    base = baselines["ws-01"]
    assert base.sample_count == 2
    assert base.has_edge("explorer.exe", "chrome.exe")
    assert base.has_exe_dir("cmd.exe", "C:\\Windows\\System32\\cmd.exe")

    restored = HostBaseline.from_json("ws-01", base.to_json())
    assert restored.sample_count == 2
    assert restored.has_edge("explorer.exe", "chrome.exe")
