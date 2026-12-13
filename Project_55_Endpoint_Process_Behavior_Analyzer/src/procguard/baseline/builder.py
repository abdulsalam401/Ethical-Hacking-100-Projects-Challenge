"""Builds per-host behavioral baselines from clean process telemetry."""

from __future__ import annotations

import json
import ntpath
import posixpath
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ..schema.events import ProcessEvent


def exe_dir(path: str) -> str:
    cleaned = path.strip().lower()
    if "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        d = ntpath.dirname(cleaned)
        return d if d.endswith("\\") else f"{d}\\"
    d = posixpath.dirname(cleaned)
    return d if d.endswith("/") else f"{d}/"


@dataclass
class HostBaseline:
    host: str
    sample_count: int = 0
    observed_edges: Counter = field(default_factory=Counter)
    observed_dirs: Counter = field(default_factory=Counter)
    observed_users: Counter = field(default_factory=Counter)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def to_json(self) -> str:
        payload = asdict(self)
        payload["observed_edges"] = dict(self.observed_edges)
        payload["observed_dirs"] = dict(self.observed_dirs)
        payload["observed_users"] = dict(self.observed_users)
        payload["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        payload["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return json.dumps(payload)

    @classmethod
    def from_json(cls, host: str, blob: str) -> HostBaseline:
        data = json.loads(blob)
        base = cls(host=host)
        base.sample_count = data["sample_count"]
        base.observed_edges = Counter(data["observed_edges"])
        base.observed_dirs = Counter(data["observed_dirs"])
        base.observed_users = Counter(data["observed_users"])
        base.first_seen = (
            datetime.fromisoformat(data["first_seen"]) if data["first_seen"] else None
        )
        base.last_seen = (
            datetime.fromisoformat(data["last_seen"]) if data["last_seen"] else None
        )
        return base

    def edge_key(self, parent_name: str, exe_name: str) -> str:
        return f"{parent_name.lower()}->{exe_name.lower()}"

    def has_edge(self, parent_name: str, exe_name: str) -> bool:
        return self.edge_key(parent_name, exe_name) in self.observed_edges

    def has_exe_dir(self, exe_name: str, path: str) -> bool:
        return f"{exe_name.lower()}@{exe_dir(path)}" in self.observed_dirs


def build_baselines(events: list[ProcessEvent]) -> dict[str, HostBaseline]:
    baselines: dict[str, HostBaseline] = {}
    for ev in sorted(events, key=lambda e: e.event_time):
        base = baselines.setdefault(ev.host, HostBaseline(host=ev.host))
        base.sample_count += 1
        if ev.parent_name:
            base.observed_edges[base.edge_key(ev.parent_name, ev.exe_name)] += 1
        base.observed_dirs[f"{ev.exe_name}@{exe_dir(ev.exe_path)}"] += 1
        base.observed_users[ev.user] += 1
        base.first_seen = base.first_seen or ev.event_time
        base.last_seen = ev.event_time
    return baselines
