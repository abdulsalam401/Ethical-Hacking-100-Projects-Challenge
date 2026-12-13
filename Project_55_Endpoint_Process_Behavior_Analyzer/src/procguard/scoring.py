from __future__ import annotations

from .config import Settings
from .detect.base import Finding
from .schema.enums import Severity


def score(findings: list[Finding], settings: Settings) -> tuple[int, Severity]:
    total = sum(f.weight or settings.weights.get(f.type, 10) for f in findings)
    total = max(0, min(total, 100))
    bands = settings.severity_bands
    if total >= bands.get("critical", 75):
        severity = Severity.CRITICAL
    elif total >= bands.get("high", 50):
        severity = Severity.HIGH
    elif total >= bands.get("medium", 25):
        severity = Severity.MEDIUM
    elif total > 0:
        severity = Severity.LOW
    else:
        severity = Severity.INFO
    return total, severity
