from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol
from urllib.parse import unquote_plus

from ..analytics.baseline import AppBaseline
from ..config import Allowlist, Settings
from ..schema.enums import FindingType
from ..schema.events import WafEvent


@dataclass
class Finding:
    type: FindingType
    reason: str
    evidence: dict
    weight: int = 0


@dataclass
class IpWindowState:
    requests: deque = field(default_factory=lambda: deque(maxlen=2048))
    probed_paths: deque = field(default_factory=lambda: deque(maxlen=1024))


@dataclass
class Context:
    event: WafEvent
    app_baseline: AppBaseline | None
    ip_baseline: AppBaseline | None
    ip_state: IpWindowState
    settings: Settings
    allowlist: Allowlist

    @property
    def decoded_surface(self) -> str:
        """URL-decoded combined URI, query, and body inspection surface."""
        raw = " ".join(p for p in (self.event.uri, self.event.query, self.event.body) if p)
        once = unquote_plus(raw)
        return unquote_plus(once)


class Detector(Protocol):
    def __call__(self, ctx: Context) -> Finding | None: ...


def cutoff_time(ts: datetime, minutes: int) -> datetime:
    return ts - timedelta(minutes=minutes)
