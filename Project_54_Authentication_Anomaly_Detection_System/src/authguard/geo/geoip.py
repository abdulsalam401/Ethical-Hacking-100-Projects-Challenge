"""Offline longest-prefix geolocation."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from math import asin, cos, radians, sin, sqrt
from pathlib import Path

from ..config import DEFAULT_GEO


@dataclass(frozen=True)
class GeoPoint:
    country: str
    city: str
    lat: float
    lon: float
    tz_offset: int


class GeoResolver:
    def __init__(self, table: dict[str, dict]) -> None:
        self._nets = sorted(
            ((ipaddress.ip_network(cidr), GeoPoint(**data)) for cidr, data in table.items()),
            key=lambda pair: pair[0].prefixlen,
            reverse=True,
        )

    @classmethod
    def load(cls, path: Path | None = None) -> GeoResolver:
        return cls(json.loads((path or DEFAULT_GEO).read_text()))

    def lookup(self, ip: str) -> GeoPoint | None:
        addr = ipaddress.ip_address(ip)
        for net, point in self._nets:
            if addr in net:
                return point
        return None


@lru_cache(maxsize=1)
def get_resolver() -> GeoResolver:
    return GeoResolver.load()


def haversine_km(a: GeoPoint, b: GeoPoint) -> float:
    lat1, lon1, lat2, lon2 = map(radians, (a.lat, a.lon, b.lat, b.lon))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 6371.0 * 2 * asin(sqrt(h))


def local_hour(utc_dt: datetime, point: GeoPoint) -> float:
    shifted = utc_dt + timedelta(minutes=point.tz_offset)
    return shifted.hour + shifted.minute / 60
