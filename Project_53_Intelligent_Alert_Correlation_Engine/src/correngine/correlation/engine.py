"""Correlation engine: deduplicate, match rules, and build ranked incidents."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict

from ..mapping.mitre import tactics_for
from ..schema.events import NormalizedEvent
from .models import (
    CorrelationResult,
    DuplicateGroup,
    EntitySet,
    Incident,
    TimelineEntry,
)
from .rules import RULES
from .scoring import (
    SEVERITY_SCORES,
    CorrelationMatch,
    CorrelationRule,
    confidence_breakdown,
    confidence_label,
    duration_seconds,
    highest_asset_criticality,
    highest_severity,
    priority_breakdown,
    priority_label,
)


def _deduplicate(
    events: list[NormalizedEvent],
) -> tuple[list[NormalizedEvent], list[DuplicateGroup], int]:
    groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        groups[event.fingerprint].append(event)

    unique = [
        sorted(items, key=lambda event: (event.event_time, event.event_id))[0]
        for items in groups.values()
    ]
    unique.sort(key=lambda event: (event.event_time, event.event_id))
    duplicates: list[DuplicateGroup] = []
    suppressed = 0
    for fingerprint, items in groups.items():
        if len(items) <= 1:
            continue
        suppressed += len(items) - 1
        ordered = sorted(items, key=lambda event: (event.event_time, event.event_id))
        duplicates.append(
            DuplicateGroup(
                fingerprint=fingerprint,
                count=len(items),
                action=ordered[0].action,
                host=ordered[0].host,
                first_seen=ordered[0].event_time,
                sources=sorted({item.source_type.value for item in ordered}),
                event_ids=[item.event_id for item in ordered],
            )
        )
    duplicates.sort(key=lambda group: (-group.count, group.first_seen))
    return unique, duplicates, suppressed


def _incident_id(rule_id: str, key: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{key}".encode()).hexdigest()[:10].upper()
    return f"INC-{digest}"


def _build_incident(match: CorrelationMatch) -> Incident:
    events = sorted(match.events, key=lambda event: (event.event_time, event.event_id))
    first_seen = events[0].event_time
    last_seen = events[-1].event_time
    severity = highest_severity(events, match.severity_floor)
    asset = highest_asset_criticality(events)
    confidence, confidence_components = confidence_breakdown(match, events)
    priority_score, score_components = priority_breakdown(
        severity=severity,
        confidence=confidence,
        asset=asset,
        event_count=len(events),
    )
    techniques = sorted(
        set(match.techniques).union(*(set(event.mitre_techniques) for event in events))
    )

    return Incident(
        incident_id=_incident_id(match.rule_id, match.key),
        rule_id=match.rule_id,
        title=match.title,
        summary=match.summary,
        severity=severity,
        severity_score=SEVERITY_SCORES[severity],
        confidence=confidence,
        confidence_label=confidence_label(confidence),
        priority=priority_label(priority_score),
        priority_score=priority_score,
        asset_criticality=asset,
        event_count=len(events),
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds(first_seen, last_seen),
        event_ids=[event.event_id for event in events],
        entities=EntitySet.from_events(events),
        mitre_techniques=techniques,
        mitre_tactics=tactics_for(techniques),
        timeline=[TimelineEntry.from_event(event) for event in events],
        score_components=score_components,
        confidence_components=confidence_components,
        recommended_actions=list(match.recommended_actions),
    )


class CorrelationEngine:
    """Deterministic rule-based correlation over normalized events."""

    def __init__(
        self,
        rules: tuple[CorrelationRule, ...] = RULES,
        *,
        dedupe: bool = True,
    ) -> None:
        self.rules = rules
        self.dedupe = dedupe

    def correlate(self, events: list[NormalizedEvent]) -> CorrelationResult:
        processed = len(events)
        if self.dedupe:
            unique, duplicates, suppressed = _deduplicate(events)
        else:
            unique = sorted(events, key=lambda event: (event.event_time, event.event_id))
            duplicates, suppressed = [], 0

        incidents: list[Incident] = []
        for rule in self.rules:
            for match in rule(unique):
                incidents.append(_build_incident(match))

        incidents.sort(
            key=lambda incident: (
                -incident.priority_score,
                -incident.confidence,
                incident.first_seen,
                incident.incident_id,
            )
        )
        rule_counts = Counter(incident.rule_id for incident in incidents)
        return CorrelationResult(
            events_processed=processed,
            unique_events=len(unique),
            duplicate_events_suppressed=suppressed,
            duplicate_groups=duplicates,
            incident_count=len(incidents),
            rule_counts=dict(sorted(rule_counts.items())),
            incidents=incidents,
        )
