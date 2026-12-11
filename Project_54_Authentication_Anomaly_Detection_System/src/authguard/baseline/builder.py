"""Builds per-user behavioural baselines from a clean window."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ..geo.geoip import GeoPoint, get_resolver, local_hour
from ..schema.enums import AuthResult
from ..schema.events import AuthEvent
from .stats import mean_resultant


@dataclass
class Baseline:
    user: str
    sample_count: int = 0
    success_count: int = 0
    mean_hour: float = 0.0
    hour_resultant: float = 0.0
    countries: Counter = field(default_factory=Counter)
    ip_prefixes: Counter = field(default_factory=Counter)
    devices: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def to_json(self) -> str:
        payload = asdict(self)
        payload["countries"] = dict(self.countries)
        payload["ip_prefixes"] = dict(self.ip_prefixes)
        payload["devices"] = sorted(self.devices)
        payload["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        payload["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return json.dumps(payload)

    @classmethod
    def from_json(cls, user: str, blob: str) -> Baseline:
        data = json.loads(blob)
        base = cls(user=user)
        for key in ("sample_count", "success_count", "mean_hour", "hour_resultant"):
            setattr(base, key, data[key])
        base.countries = Counter(data["countries"])
        base.ip_prefixes = Counter(data["ip_prefixes"])
        base.devices = set(data["devices"])
        base.first_seen = (
            datetime.fromisoformat(data["first_seen"]) if data["first_seen"] else None
        )
        base.last_seen = (
            datetime.fromisoformat(data["last_seen"]) if data["last_seen"] else None
        )
        return base

    @property
    def mature(self) -> bool:
        return self.sample_count > 0


def _prefix(ip: str) -> str:
    return ".".join(ip.split(".")[:3])


def build_baselines(events: list[AuthEvent]) -> dict[str, Baseline]:
    resolver = get_resolver()
    hours: dict[str, list[float]] = {}
    baselines: dict[str, Baseline] = {}

    for event in sorted(events, key=lambda e: e.event_time):
        base = baselines.setdefault(event.user, Baseline(user=event.user))
        base.sample_count += 1
        if event.result is AuthResult.SUCCESS:
            base.success_count += 1
            base.devices.add(event.device_key)
            base.ip_prefixes[_prefix(event.src_ip)] += 1
            point: GeoPoint | None = resolver.lookup(event.src_ip)
            if point:
                base.countries[point.country] += 1
                hours.setdefault(event.user, []).append(local_hour(event.event_time, point))
        base.first_seen = base.first_seen or event.event_time
        base.last_seen = event.event_time

    for user, observed in hours.items():
        baselines[user].mean_hour, baselines[user].hour_resultant = mean_resultant(observed)

    return baselines
