import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from procguard.baseline.builder import HostBaseline
from procguard.config import Allowlist, Settings
from procguard.detect.base import ProcessContext
from procguard.schema.events import ProcessEvent
from procguard.tree.builder import ProcessForest, build_process_forest


@pytest.fixture
def settings() -> Settings:
    return Settings.load()


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist.load()


def make_event(**kw) -> ProcessEvent:
    base = {
        "event_time": "2026-12-10T10:00:00Z",
        "source_type": "sysmon_e1",
        "source_name": "sysmon",
        "host": "ws-test-01",
        "user": "CORP\\alice",
        "pid": 2000,
        "ppid": 1000,
        "exe_path": "C:\\Windows\\System32\\cmd.exe",
        "cmdline": "cmd.exe /c echo ok",
        "parent_exe": "C:\\Windows\\explorer.exe",
        "integrity_level": "medium",
    }
    base.update(kw)
    return ProcessEvent(**base)


def make_ctx(
    ev: ProcessEvent,
    settings: Settings,
    allowlist: Allowlist,
    *,
    events: list[ProcessEvent] | None = None,
    baseline: HostBaseline | None = None,
) -> ProcessContext:
    forest: ProcessForest = build_process_forest(events or [ev])
    node = forest.get(ev.event_id)
    assert node is not None
    return ProcessContext(
        event=ev,
        node=node,
        ancestors=forest.ancestors(ev.event_id),
        descendants=forest.descendants(ev.event_id),
        baseline=baseline,
        settings=settings,
        allowlist=allowlist,
    )
