from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from ..baseline.builder import Baseline
from ..config import Allowlist, Settings
from ..geo.geoip import GeoPoint, local_hour
from ..schema.enums import FindingType
from ..schema.events import AuthEvent


@dataclass
class Finding:
    type: FindingType
    reason: str
    evidence: dict
    weight: int = 0


@dataclass
class UserState:
    last_success_time: datetime | None = None
    last_success_geo: GeoPoint | None = None
    failures: deque = field(default_factory=lambda: deque(maxlen=128))


@dataclass
class IpState:
    attempts: deque = field(default_factory=lambda: deque(maxlen=512))


@dataclass
class Context:
    event: AuthEvent
    baseline: Baseline | None
    user_state: UserState
    ip_state: IpState
    geo: GeoPoint | None
    settings: Settings
    allowlist: Allowlist

    @property
    def local_hour(self) -> float | None:
        if not self.geo:
            return None
        return local_hour(self.event.event_time, self.geo)

    @property
    def trusted_travel_context(self) -> bool:
        """True when both the country and device are explicitly allowlisted for the user."""
        if not self.geo:
            return False
        return self.allowlist.country_trusted(
            self.event.user, self.geo.country
        ) and self.allowlist.device_trusted(
            self.event.user, self.event.device_key, self.event.device_id
        )


class Detector(Protocol):
    def __call__(self, ctx: Context) -> Finding | None: ...
