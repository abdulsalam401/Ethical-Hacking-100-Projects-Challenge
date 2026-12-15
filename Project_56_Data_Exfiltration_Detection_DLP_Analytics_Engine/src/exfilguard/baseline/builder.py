"""Builds per-user and per-host behavioral baselines from clean telemetry."""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ..schema.enums import SourceType
from ..schema.events import ExfilEvent, parent_dir
from .stats import mean_resultant


@dataclass
class EntityBaseline:
    entity_key: str
    sample_count: int = 0
    upload_count: int = 0
    mean_upload_bytes: float = 0.0
    std_upload_bytes: float = 0.0
    max_upload_bytes: int = 0
    mean_files_per_window: float = 0.0
    mean_hour: float = 0.0
    hour_resultant: float = 0.0
    observed_domains: Counter = field(default_factory=Counter)
    observed_dirs: Counter = field(default_factory=Counter)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def to_json(self) -> str:
        payload = asdict(self)
        payload["observed_domains"] = dict(self.observed_domains)
        payload["observed_dirs"] = dict(self.observed_dirs)
        payload["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        payload["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return json.dumps(payload)

    @classmethod
    def from_json(cls, entity_key: str, blob: str) -> EntityBaseline:
        data = json.loads(blob)
        base = cls(entity_key=entity_key)
        for key in (
            "sample_count",
            "upload_count",
            "mean_upload_bytes",
            "std_upload_bytes",
            "max_upload_bytes",
            "mean_files_per_window",
            "mean_hour",
            "hour_resultant",
        ):
            setattr(base, key, data[key])
        base.observed_domains = Counter(data["observed_domains"])
        base.observed_dirs = Counter(data["observed_dirs"])
        base.first_seen = (
            datetime.fromisoformat(data["first_seen"]) if data["first_seen"] else None
        )
        base.last_seen = (
            datetime.fromisoformat(data["last_seen"]) if data["last_seen"] else None
        )
        return base


def _calc_stats(values: list[int]) -> tuple[float, float, int]:
    if not values:
        return 0.0, 0.0, 0
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return round(mean, 2), round(math.sqrt(var), 2), max(values)


def build_baselines(
    events: list[ExfilEvent], *, window_minutes: int = 30
) -> dict[str, EntityBaseline]:
    baselines: dict[str, EntityBaseline] = {}
    uploads: dict[str, list[int]] = {}
    hours: dict[str, list[float]] = {}
    window_files: dict[str, Counter] = {}

    for ev in sorted(events, key=lambda e: e.event_time):
        bucket = int(ev.event_time.timestamp() // (window_minutes * 60))
        for key in (f"user:{ev.user}", f"host:{ev.host}"):
            base = baselines.setdefault(key, EntityBaseline(entity_key=key))
            base.sample_count += 1
            base.first_seen = base.first_seen or ev.event_time
            base.last_seen = ev.event_time
            hours.setdefault(key, []).append(ev.event_time.hour + ev.event_time.minute / 60)

            if ev.source_type in {SourceType.PROXY_UPLOAD, SourceType.CLOUD_UPLOAD}:
                uploads.setdefault(key, []).append(ev.bytes_out)
                if ev.dest_domain:
                    base.observed_domains[ev.dest_domain] += 1
            elif ev.source_type is SourceType.FILE_EVENT:
                window_files.setdefault(key, Counter())[bucket] += ev.file_count
                d = parent_dir(ev.file_path)
                if d:
                    base.observed_dirs[d] += 1

    for key, base in baselines.items():
        up_vals = uploads.get(key, [])
        base.upload_count = len(up_vals)
        base.mean_upload_bytes, base.std_upload_bytes, base.max_upload_bytes = _calc_stats(up_vals)
        win_counts = list(window_files.get(key, Counter()).values())
        base.mean_files_per_window = (
            round(sum(win_counts) / len(win_counts), 2) if win_counts else 0.0
        )
        base.mean_hour, base.hour_resultant = mean_resultant(hours.get(key, []))

    return baselines
