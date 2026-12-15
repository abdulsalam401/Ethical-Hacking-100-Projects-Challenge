"""Behavioral HTTP analytics baselines per application and source IP."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ..schema.events import WafEvent


@dataclass
class AppBaseline:
    entity_key: str
    sample_count: int = 0
    mean_requests_per_window: float = 0.0
    endpoint_methods: dict[str, set[str]] = field(default_factory=dict)
    status_distribution: Counter = field(default_factory=Counter)
    known_endpoints: Counter = field(default_factory=Counter)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def to_json(self) -> str:
        payload = asdict(self)
        payload["endpoint_methods"] = {
            ep: sorted(methods) for ep, methods in self.endpoint_methods.items()
        }
        payload["status_distribution"] = dict(self.status_distribution)
        payload["known_endpoints"] = dict(self.known_endpoints)
        payload["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        payload["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return json.dumps(payload)

    @classmethod
    def from_json(cls, entity_key: str, blob: str) -> AppBaseline:
        data = json.loads(blob)
        base = cls(entity_key=entity_key)
        base.sample_count = data["sample_count"]
        base.mean_requests_per_window = data["mean_requests_per_window"]
        base.endpoint_methods = {
            ep: set(methods) for ep, methods in data["endpoint_methods"].items()
        }
        base.status_distribution = Counter(data["status_distribution"])
        base.known_endpoints = Counter(data["known_endpoints"])
        base.first_seen = (
            datetime.fromisoformat(data["first_seen"]) if data["first_seen"] else None
        )
        base.last_seen = (
            datetime.fromisoformat(data["last_seen"]) if data["last_seen"] else None
        )
        return base


def build_baselines(
    events: list[WafEvent], *, window_minutes: int = 10
) -> dict[str, AppBaseline]:
    baselines: dict[str, AppBaseline] = {}
    win_counts: dict[str, Counter] = {}

    for ev in sorted(events, key=lambda e: e.event_time):
        bucket = int(ev.event_time.timestamp() // (window_minutes * 60))
        for key in (f"app:{ev.host}", f"ip:{ev.src_ip}"):
            base = baselines.setdefault(key, AppBaseline(entity_key=key))
            base.sample_count += 1
            base.first_seen = base.first_seen or ev.event_time
            base.last_seen = ev.event_time
            base.status_distribution[str(ev.status)] += 1
            base.known_endpoints[ev.endpoint] += 1
            base.endpoint_methods.setdefault(ev.endpoint, set()).add(ev.method)
            win_counts.setdefault(key, Counter())[bucket] += 1

    for key, base in baselines.items():
        vals = list(win_counts.get(key, Counter()).values())
        base.mean_requests_per_window = round(sum(vals) / len(vals), 2) if vals else 0.0

    return baselines
