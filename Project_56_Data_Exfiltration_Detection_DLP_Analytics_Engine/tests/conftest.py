import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from exfilguard.baseline.builder import EntityBaseline
from exfilguard.config import Allowlist, Settings
from exfilguard.detect.base import Context, HostWindowState, UserWindowState
from exfilguard.schema.events import ExfilEvent


@pytest.fixture
def settings() -> Settings:
    return Settings.load()


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist.load()


def make_event(**kw) -> ExfilEvent:
    base = {
        "event_time": "2026-12-14T12:00:00Z",
        "source_type": "file_event",
        "source_name": "dlp_agent",
        "user": "alice",
        "host": "ws-exec-01",
        "action": "access",
        "file_path": "C:\\Users\\alice\\Documents\\doc.docx",
        "file_size": 1024,
        "sensitivity": "internal",
    }
    base.update(kw)
    return ExfilEvent(**base)


def make_ctx(
    ev: ExfilEvent,
    settings: Settings,
    allowlist: Allowlist,
    *,
    user_baseline: EntityBaseline | None = None,
) -> Context:
    return Context(
        event=ev,
        user_baseline=user_baseline,
        host_baseline=None,
        user_state=UserWindowState(),
        host_state=HostWindowState(),
        settings=settings,
        allowlist=allowlist,
    )
