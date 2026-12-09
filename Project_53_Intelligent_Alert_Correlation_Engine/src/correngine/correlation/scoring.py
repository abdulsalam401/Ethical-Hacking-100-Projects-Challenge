"""Correlation engine, rule matches, and incident scoring."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from ..schema.enums import AssetCriticality, Severity
from ..schema.events import NormalizedEvent
from .models import ConfidenceComponent, ScoreComponent

SEVERITY_SCORES: dict[Severity, float] = {
    Severity.INFO: 10.0,
    Severity.LOW: 25.0,
    Severity.MEDIUM: 50.0,
    Severity.HIGH: 75.0,
    Severity.CRITICAL: 95.0,
}

ASSET_SCORES: dict[AssetCriticality, float] = {
    AssetCriticality.LOW: 20.0,
    AssetCriticality.MEDIUM: 50.0,
    AssetCriticality.HIGH: 75.0,
    AssetCriticality.CRITICAL: 100.0,
}

PRIORITY_WEIGHTS = {
    "severity": 0.35,
    "confidence": 0.30,
    "asset_criticality": 0.20,
    "frequency": 0.15,
}


@dataclass(frozen=True)
class CorrelationMatch:
    """A rule hit before scores and timeline are attached."""

    rule_id: str
    title: str
    summary: str
    events: tuple[NormalizedEvent, ...]
    key: str
    severity_floor: Severity
    base_confidence: float
    entity_bonus: float
    techniques: tuple[str, ...]
    recommended_actions: tuple[str, ...]


CorrelationRule = Callable[[list[NormalizedEvent]], list[CorrelationMatch]]


def highest_severity(events: list[NormalizedEvent], floor: Severity) -> Severity:
    best = floor
    for event in events:
        if SEVERITY_SCORES[event.severity] > SEVERITY_SCORES[best]:
            best = event.severity
    return best


def highest_asset_criticality(events: list[NormalizedEvent]) -> AssetCriticality:
    best = AssetCriticality.LOW
    for event in events:
        if ASSET_SCORES[event.asset_criticality] > ASSET_SCORES[best]:
            best = event.asset_criticality
    return best


def confidence_breakdown(
    match: CorrelationMatch, events: list[NormalizedEvent]
) -> tuple[float, list[ConfidenceComponent]]:
    sources = {e.source_type for e in events}
    volume = min(10.0, max(0, len(events) - 2) * 2.0)
    diversity = min(10.0, max(0, len(sources) - 1) * 5.0)
    technique_support = 5.0 if any(e.mitre_techniques for e in events) else 0.0

    components = [
        ConfidenceComponent(
            name="Rule strength",
            points=round(match.base_confidence, 1),
            rationale="Base confidence assigned to the correlation pattern.",
        ),
        ConfidenceComponent(
            name="Evidence volume",
            points=round(volume, 1),
            rationale=f"{len(events)} related events strengthen the pattern.",
        ),
        ConfidenceComponent(
            name="Source diversity",
            points=round(diversity, 1),
            rationale=f"{len(sources)} independent telemetry source(s) agree.",
        ),
        ConfidenceComponent(
            name="Entity overlap",
            points=round(match.entity_bonus, 1),
            rationale="Events share strong host/user/network entities.",
        ),
        ConfidenceComponent(
            name="ATT&CK support",
            points=technique_support,
            rationale="At least one event has a mapped technique.",
        ),
    ]
    score = min(99.0, sum(component.points for component in components))
    return round(score, 1), components


def confidence_label(score: float) -> str:
    if score >= 85:
        return "high"
    if score >= 65:
        return "medium"
    return "low"


def priority_breakdown(
    *,
    severity: Severity,
    confidence: float,
    asset: AssetCriticality,
    event_count: int,
) -> tuple[float, list[ScoreComponent]]:
    severity_value = SEVERITY_SCORES[severity]
    asset_value = ASSET_SCORES[asset]
    frequency_value = min(100.0, 40.0 + event_count * 8.0)
    inputs = {
        "severity": (
            severity_value,
            PRIORITY_WEIGHTS["severity"],
            f"Maximum incident severity is {severity.value}.",
        ),
        "confidence": (
            confidence,
            PRIORITY_WEIGHTS["confidence"],
            "Correlation confidence contributes to analyst urgency.",
        ),
        "asset_criticality": (
            asset_value,
            PRIORITY_WEIGHTS["asset_criticality"],
            f"Highest involved asset criticality is {asset.value}.",
        ),
        "frequency": (
            frequency_value,
            PRIORITY_WEIGHTS["frequency"],
            f"{event_count} related events, capped to avoid alert spam dominance.",
        ),
    }
    components = [
        ScoreComponent(
            name=name,
            input_score=round(value, 1),
            weight=weight,
            points=round(value * weight, 2),
            rationale=rationale,
        )
        for name, (value, weight, rationale) in inputs.items()
    ]
    total = round(sum(component.points for component in components), 2)
    return total, components


def priority_label(score: float) -> str:
    if score >= 85:
        return "P1 Critical"
    if score >= 70:
        return "P2 High"
    if score >= 50:
        return "P3 Medium"
    return "P4 Low"


def duration_seconds(first: datetime, last: datetime) -> float:
    return round(max(0.0, (last - first).total_seconds()), 3)
