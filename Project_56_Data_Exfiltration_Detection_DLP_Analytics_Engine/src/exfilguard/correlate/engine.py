"""Correlates single-stage findings into multi-stage exfiltration incidents."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..config import Settings
from ..detect.engine import Alert
from ..schema.enums import ExfilStage, FindingType, Severity

_STAGE_MAP = {
    FindingType.BULK_COLLECTION: ExfilStage.COLLECTION,
    FindingType.DATA_STAGING: ExfilStage.STAGING,
    FindingType.ARCHIVE_PREPARATION: ExfilStage.ARCHIVE,
    FindingType.UNUSUAL_OUTBOUND_TRANSFER: ExfilStage.TRANSFER,
    FindingType.CLOUD_STORAGE_MISUSE: ExfilStage.TRANSFER,
    FindingType.REMOVABLE_MEDIA_COPY: ExfilStage.TRANSFER,
    FindingType.SENSITIVE_DATA_MOVEMENT: ExfilStage.TRANSFER,
}


@dataclass
class TimelineStep:
    timestamp: datetime
    stage: ExfilStage
    finding_type: FindingType
    summary: str
    estimated_bytes: int


@dataclass
class Incident:
    id: str
    user: str
    host: str
    start_time: datetime
    end_time: datetime
    stages: list[ExfilStage]
    finding_types: list[FindingType]
    timeline: list[TimelineStep]
    estimated_bytes: int
    score: int
    severity: Severity
    destinations: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "incident_id": self.id,
            "user": self.user,
            "host": self.host,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "stages": [s.value for s in self.stages],
            "finding_types": [f.value for f in self.finding_types],
            "estimated_bytes": self.estimated_bytes,
            "score": self.score,
            "severity": self.severity.value,
            "destinations": self.destinations,
            "alert_ids": self.alert_ids,
            "explanation": self.explanation,
            "timeline": [
                {
                    "timestamp": step.timestamp.isoformat(),
                    "stage": step.stage.value,
                    "finding_type": step.finding_type.value,
                    "summary": step.summary,
                    "estimated_bytes": step.estimated_bytes,
                }
                for step in self.timeline
            ],
        }


def _severity_from_score(val: int, settings: Settings) -> Severity:
    bands = settings.severity_bands
    if val >= bands.get("critical", 75):
        return Severity.CRITICAL
    if val >= bands.get("high", 50):
        return Severity.HIGH
    if val >= bands.get("medium", 25):
        return Severity.MEDIUM
    return Severity.LOW if val > 0 else Severity.INFO


def _build_incident(cluster: list[Alert], settings: Settings) -> Incident | None:
    steps: list[TimelineStep] = []
    seen_stages: list[ExfilStage] = []
    seen_types: list[FindingType] = []
    destinations: set[str] = set()
    transfer_bytes = 0

    for alert in cluster:
        if alert.event.dest_domain:
            destinations.add(alert.event.dest_domain)
        elif alert.event.device_id:
            destinations.add(f"usb:{alert.event.device_id}")
        for f in alert.findings:
            stage = _STAGE_MAP.get(f.type)
            if stage and stage not in seen_stages:
                seen_stages.append(stage)
            if f.type not in seen_types:
                seen_types.append(f.type)
            if stage:
                steps.append(
                    TimelineStep(
                        timestamp=alert.ts,
                        stage=stage,
                        finding_type=f.type,
                        summary=f.reason,
                        estimated_bytes=f.estimated_bytes,
                    )
                )
        if any(_STAGE_MAP.get(f.type) is ExfilStage.TRANSFER for f in alert.findings):
            transfer_bytes += alert.estimated_bytes

    # Require multi-stage progression including an egress/transfer stage
    if ExfilStage.TRANSFER not in seen_stages or len(seen_stages) < 2:
        return None

    if FindingType.MULTI_STAGE_EXFILTRATION not in seen_types:
        seen_types.append(FindingType.MULTI_STAGE_EXFILTRATION)

    base_score = min(100, max(a.score for a in cluster) + (len(seen_stages) - 1) * 15)
    if len(seen_stages) >= 3:
        multi_w = settings.weights.get(FindingType.MULTI_STAGE_EXFILTRATION, 45)
        base_score = max(base_score, multi_w + 40)
    base_score = min(100, base_score)

    stage_chain = " -> ".join(s.value for s in seen_stages)
    dest_str = ", ".join(sorted(destinations)) or "local/removable media"
    explanation = (
        f"Correlated {len(seen_stages)}-stage exfiltration chain ({stage_chain}) "
        f"for {cluster[0].user} on {cluster[0].host} targeting {dest_str} "
        f"(estimated outbound transfer: {transfer_bytes:,} bytes)."
    )

    return Incident(
        id=str(uuid.uuid4()),
        user=cluster[0].user,
        host=cluster[0].host,
        start_time=cluster[0].ts,
        end_time=cluster[-1].ts,
        stages=seen_stages,
        finding_types=seen_types,
        timeline=steps,
        estimated_bytes=transfer_bytes or max(a.estimated_bytes for a in cluster),
        score=base_score,
        severity=_severity_from_score(base_score, settings),
        destinations=sorted(destinations),
        alert_ids=[a.id for a in cluster],
        explanation=explanation,
    )


def correlate_alerts(alerts: list[Alert], settings: Settings) -> list[Incident]:
    """Cluster per-user alerts within correlation_window_minutes into correlated incidents."""
    by_user: dict[str, list[Alert]] = {}
    for alert in sorted(alerts, key=lambda a: a.ts):
        by_user.setdefault(alert.user, []).append(alert)

    window = timedelta(minutes=settings.correlation_window_minutes)
    incidents: list[Incident] = []

    for user_alerts in by_user.values():
        cluster: list[Alert] = []
        for alert in user_alerts:
            if not cluster or (alert.ts - cluster[0].ts) <= window:
                cluster.append(alert)
            else:
                inc = _build_incident(cluster, settings)
                if inc:
                    incidents.append(inc)
                cluster = [alert]
        if cluster:
            inc = _build_incident(cluster, settings)
            if inc:
                incidents.append(inc)

    return sorted(incidents, key=lambda i: (-i.score, i.start_time))
