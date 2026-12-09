"""Serializable incident, timeline, and correlation result models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..schema.enums import (
    AssetCriticality,
    EventCategory,
    Outcome,
    Severity,
    SourceType,
)
from ..schema.events import NormalizedEvent


class TimelineEntry(BaseModel):
    """One event rendered for an analyst-facing incident timeline."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    event_time: datetime
    source_type: SourceType
    category: EventCategory
    action: str
    outcome: Outcome
    severity: Severity
    host: str
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    summary: str
    mitre_techniques: list[str] = Field(default_factory=list)

    @classmethod
    def from_event(cls, event: NormalizedEvent) -> TimelineEntry:
        text = event.action.replace("_", " ")
        summary = f"{text} on {event.host}"
        if event.user:
            summary += f" by {event.user}"
        if event.network and event.network.src_ip and event.network.dst_ip:
            port = f":{event.network.dst_port}" if event.network.dst_port else ""
            summary += f" ({event.network.src_ip} -> {event.network.dst_ip}{port})"
        elif event.network and event.network.domain:
            summary += f" (DNS: {event.network.domain})"
        if event.file and event.file.path:
            summary += f" [{event.file.path}]"
        return cls(
            event_id=event.event_id,
            event_time=event.event_time,
            source_type=event.source_type,
            category=event.category,
            action=event.action,
            outcome=event.outcome,
            severity=event.severity,
            host=event.host,
            user=event.user,
            src_ip=event.network.src_ip if event.network else None,
            dst_ip=event.network.dst_ip if event.network else None,
            dst_port=event.network.dst_port if event.network else None,
            summary=summary,
            mitre_techniques=event.mitre_techniques,
        )


class EntitySet(BaseModel):
    """Entities shared by the events in one incident."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    src_ips: list[str] = Field(default_factory=list)
    dst_ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)

    @classmethod
    def from_events(cls, events: list[NormalizedEvent]) -> EntitySet:
        return cls(
            hosts=sorted({e.host for e in events}),
            users=sorted({e.user for e in events if e.user}),
            src_ips=sorted({e.network.src_ip for e in events if e.network and e.network.src_ip}),
            dst_ips=sorted({e.network.dst_ip for e in events if e.network and e.network.dst_ip}),
            domains=sorted({e.network.domain for e in events if e.network and e.network.domain}),
            processes=sorted({e.process.name for e in events if e.process and e.process.name}),
            files=sorted({e.file.path for e in events if e.file and e.file.path}),
        )


class ScoreComponent(BaseModel):
    """One explainable component of an incident priority score."""

    model_config = ConfigDict(extra="forbid")

    name: str
    input_score: float
    weight: float
    points: float
    rationale: str


class ConfidenceComponent(BaseModel):
    """One additive component of incident confidence."""

    model_config = ConfigDict(extra="forbid")

    name: str
    points: float
    rationale: str


class DuplicateGroup(BaseModel):
    """Exact duplicate alerts identified by fingerprint."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    count: int
    action: str
    host: str
    first_seen: datetime
    sources: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    """A correlated investigation lead, not a confirmed compromise."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    rule_id: str
    title: str
    summary: str

    severity: Severity
    severity_score: float
    confidence: float
    confidence_label: str
    priority: str
    priority_score: float
    asset_criticality: AssetCriticality

    event_count: int
    first_seen: datetime
    last_seen: datetime
    duration_seconds: float
    event_ids: list[str] = Field(default_factory=list)

    entities: EntitySet
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    score_components: list[ScoreComponent] = Field(default_factory=list)
    confidence_components: list[ConfidenceComponent] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


class CorrelationResult(BaseModel):
    """Complete output of one correlation run."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    events_processed: int
    unique_events: int
    duplicate_events_suppressed: int
    duplicate_groups: list[DuplicateGroup] = Field(default_factory=list)
    incident_count: int
    rule_counts: dict[str, int] = Field(default_factory=dict)
    incidents: list[Incident] = Field(default_factory=list)
    disclaimer: str = (
        "Correlation output is an investigation lead. It does not confirm "
        "compromise or authorize automatic containment."
    )

    def summary(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "events_processed": self.events_processed,
            "unique_events": self.unique_events,
            "duplicate_events_suppressed": self.duplicate_events_suppressed,
            "duplicate_groups": [group.model_dump(mode="json") for group in self.duplicate_groups],
            "incident_count": self.incident_count,
            "rule_counts": dict(self.rule_counts),
            "incidents": [
                {
                    "incident_id": incident.incident_id,
                    "rule_id": incident.rule_id,
                    "title": incident.title,
                    "severity": incident.severity.value,
                    "confidence": incident.confidence,
                    "confidence_label": incident.confidence_label,
                    "priority": incident.priority,
                    "priority_score": incident.priority_score,
                    "event_count": incident.event_count,
                    "hosts": incident.entities.hosts,
                    "users": incident.entities.users,
                    "src_ips": incident.entities.src_ips,
                    "dst_ips": incident.entities.dst_ips,
                    "mitre_techniques": incident.mitre_techniques,
                    "mitre_tactics": incident.mitre_tactics,
                    "first_seen": incident.first_seen.isoformat(),
                    "last_seen": incident.last_seen.isoformat(),
                }
                for incident in self.incidents
            ],
            "disclaimer": self.disclaimer,
        }
