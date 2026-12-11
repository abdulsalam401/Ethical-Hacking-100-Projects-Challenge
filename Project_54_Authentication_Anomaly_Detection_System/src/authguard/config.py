from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .schema.enums import FindingType

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "default.json"
DEFAULT_ALLOWLIST = ROOT / "data" / "allowlist.json"
DEFAULT_GEO = ROOT / "data" / "geo" / "geo_table.json"


@dataclass(frozen=True)
class Settings:
    window_minutes: int = 15
    brute_force_min_failures: int = 5
    spray_min_users: int = 8
    spray_max_attempts_per_user: int = 3
    success_after_failures_min: int = 3
    impossible_travel_kmh: float = 900.0
    impossible_travel_min_km: float = 500.0
    unusual_time_tolerance_hours: float = 4.0
    unusual_time_min_resultant: float = 0.5
    min_baseline_samples: int = 20
    suppression_minutes: int = 30
    weights: dict[FindingType, int] = field(default_factory=dict)
    severity_bands: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        source = Path(os.getenv("AUTHGUARD_CONFIG", path or DEFAULT_CONFIG))
        data = json.loads(source.read_text())
        weights = {FindingType(k): v for k, v in data.pop("weights", {}).items()}
        return cls(weights=weights, **data)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.load()


class Allowlist:
    def __init__(self, payload: dict) -> None:
        self.cidrs = [ipaddress.ip_network(c) for c in payload.get("trusted_cidrs", [])]
        self.users = payload.get("users", {})

    @classmethod
    def load(cls, path: Path | None = None) -> Allowlist:
        source = Path(os.getenv("AUTHGUARD_ALLOWLIST", path or DEFAULT_ALLOWLIST))
        return cls(json.loads(source.read_text()) if source.exists() else {})

    def ip_trusted(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.cidrs)

    def user_fully_trusted(self, user: str) -> bool:
        return bool(self.users.get(user, {}).get("always_trusted"))

    def country_trusted(self, user: str, country: str | None) -> bool:
        return bool(country) and country in self.users.get(user, {}).get("trusted_countries", [])

    def device_trusted(self, user: str, device_key: str, device_id: str | None = None) -> bool:
        trusted = self.users.get(user, {}).get("trusted_device_ids", [])
        if device_key in trusted:
            return True
        return bool(device_id) and device_id in trusted
