import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wafsentinel.analytics.baseline import AppBaseline
from wafsentinel.config import Allowlist, Settings
from wafsentinel.detection.base import Context, IpWindowState
from wafsentinel.schema.events import WafEvent


@pytest.fixture
def settings() -> Settings:
    return Settings.load()


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist.load()


def make_event(**kw) -> WafEvent:
    base = {
        "event_time": "2026-12-15T10:00:00Z",
        "source_type": "modsecurity",
        "source_name": "modsecurity",
        "src_ip": "203.0.113.50",
        "method": "GET",
        "uri": "/products",
        "host": "shop.corp.example",
        "status": 200,
        "waf_action": "allow",
    }
    base.update(kw)
    return WafEvent(**base)


def make_ctx(
    ev: WafEvent,
    settings: Settings,
    allowlist: Allowlist,
    *,
    app_baseline: AppBaseline | None = None,
) -> Context:
    return Context(
        event=ev,
        app_baseline=app_baseline,
        ip_baseline=None,
        ip_state=IpWindowState(),
        settings=settings,
        allowlist=allowlist,
    )
