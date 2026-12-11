"""Circular statistics over hours-of-day."""

from __future__ import annotations

import math


def _angles(hours: list[float]) -> list[float]:
    return [h / 24 * 2 * math.pi for h in hours]


def mean_resultant(hours: list[float]) -> tuple[float, float]:
    """Return (mean_hour, resultant_length). R near 1 = tight habit."""
    if not hours:
        return 0.0, 0.0
    angles = _angles(hours)
    s = sum(math.sin(a) for a in angles) / len(angles)
    c = sum(math.cos(a) for a in angles) / len(angles)
    resultant = math.hypot(s, c)
    mean = (math.atan2(s, c) % (2 * math.pi)) / (2 * math.pi) * 24
    return mean, resultant


def hour_distance(a: float, b: float) -> float:
    """Shortest angular distance between two hours, 0-12."""
    delta = abs(a - b) % 24
    return min(delta, 24 - delta)
