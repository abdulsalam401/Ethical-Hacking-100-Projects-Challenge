import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authguard.baseline.builder import Baseline
from authguard.config import Allowlist, Settings
from authguard.detect.base import Context, IpState, UserState
from authguard.geo.geoip import GeoResolver
from authguard.schema.events import AuthEvent

RESOLVER = GeoResolver.load()


@pytest.fixture
def settings() -> Settings:
    return Settings.load()


@pytest.fixture
def allowlist() -> Allowlist:
    return Allowlist(
        {"trusted_cidrs": ["10.8.0.0/24"], "users": {"svc_x": {"always_trusted": True}}}
    )


def event(**kw) -> AuthEvent:
    base = {
        "event_time": "2026-12-08T10:00:00Z",
        "source_type": "web_idp",
        "source_name": "idp",
        "user": "j.rivera",
        "src_ip": "81.2.69.10",
        "result": "success",
    }
    base.update(kw)
    return AuthEvent(**base)


def context(ev, settings, allowlist, baseline=None) -> Context:
    return Context(
        event=ev,
        baseline=baseline,
        user_state=UserState(),
        ip_state=IpState(),
        geo=RESOLVER.lookup(ev.src_ip),
        settings=settings,
        allowlist=allowlist,
    )


@pytest.fixture
def mature_baseline() -> Baseline:
    b = Baseline(
        user="j.rivera",
        sample_count=60,
        success_count=58,
        mean_hour=10.0,
        hour_resultant=0.9,
    )
    b.devices = {event(device_id="known-dev").device_key}
    b.countries["GB"] = 58
    b.ip_prefixes["81.2.69"] = 58
    return b
