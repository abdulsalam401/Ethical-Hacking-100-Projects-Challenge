from __future__ import annotations

from ..config import Settings
from ..schema.enums import Severity, WafAction
from ..schema.events import WafEvent


def severity_for(total: int, settings: Settings) -> Severity:
    bands = settings.severity_bands
    if total >= bands.get("critical", 75):
        return Severity.CRITICAL
    if total >= bands.get("high", 50):
        return Severity.HIGH
    if total >= bands.get("medium", 25):
        return Severity.MEDIUM
    if total > 0:
        return Severity.LOW
    return Severity.INFO


def score_findings(findings: list, event: WafEvent, settings: Settings) -> tuple[int, Severity]:
    raw = sum(f.weight or settings.weights.get(f.type, 10) for f in findings)
    if event.waf_action is WafAction.BLOCK:
        raw = int(round(raw * settings.blocked_score_multiplier))
    elif event.waf_action in {WafAction.ALLOW, WafAction.LOG, WafAction.UNKNOWN} and (
        event.status < 400
    ):
        raw += settings.allowed_success_bonus

    total = max(0, min(raw, 100))
    return total, severity_for(total, settings)
