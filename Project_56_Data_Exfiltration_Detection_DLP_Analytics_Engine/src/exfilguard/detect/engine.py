"""Detection orchestration with sliding-window state and suppression."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..baseline.builder import EntityBaseline
from ..config import Allowlist, Settings
from ..schema.enums import Severity, SourceType
from ..schema.events import ExfilEvent, parent_dir
from ..scoring import score
from .base import Context, Finding, HostWindowState, UserWindowState
from .detectors import DETECTORS


@dataclass
class Alert:
    id: str
    ts: datetime
    user: str
    host: str
    event_id: str
    score: int
    severity: Severity
    estimated_bytes: int
    findings: list[Finding]
    event: ExfilEvent
    suppressed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.id,
            "timestamp": self.ts.isoformat(),
            "user": self.user,
            "host": self.host,
            "source_type": self.event.source_type.value,
            "dest_domain": self.event.dest_domain,
            "device_id": self.event.device_id,
            "file_path": self.event.file_path,
            "estimated_bytes": self.estimated_bytes,
            "score": self.score,
            "severity": self.severity.value,
            "findings": [
                {
                    "type": f.type.value,
                    "reason": f.reason,
                    "estimated_bytes": f.estimated_bytes,
                    "evidence": f.evidence,
                }
                for f in self.findings
            ],
            "suppressed": self.suppressed,
        }


class Engine:
    def __init__(
        self,
        baselines: dict[str, EntityBaseline],
        settings: Settings,
        allowlist: Allowlist,
    ) -> None:
        self.baselines = baselines
        self.settings = settings
        self.allowlist = allowlist
        self.user_states: dict[str, UserWindowState] = {}
        self.host_states: dict[str, HostWindowState] = {}
        self._suppression: dict[tuple[str, str], datetime] = {}

    def _suppressed(self, user: str, ftype: str, ts: datetime) -> bool:
        key = (user, ftype)
        last_ts = self._suppression.get(key)
        window = timedelta(minutes=self.settings.suppression_minutes)
        if last_ts is not None and (ts - last_ts) < window:
            return True
        self._suppression[key] = ts
        return False

    def run(self, events: list[ExfilEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda e: e.event_time):
            alert = self._process(event)
            if alert:
                alerts.append(alert)
            self._update(event)
        return alerts

    def _process(self, event: ExfilEvent) -> Alert | None:
        if self.allowlist.user_always_trusted(event.user):
            return None

        ctx = Context(
            event=event,
            user_baseline=self.baselines.get(f"user:{event.user}"),
            host_baseline=self.baselines.get(f"host:{event.host}"),
            user_state=self.user_states.setdefault(event.user, UserWindowState()),
            host_state=self.host_states.setdefault(event.host, HostWindowState()),
            settings=self.settings,
            allowlist=self.allowlist,
        )

        findings: list[Finding] = []
        suppressed: list[str] = []
        for detector in DETECTORS:
            finding = detector(ctx)
            if not finding:
                continue
            if self._suppressed(event.user, finding.type.value, event.event_time):
                suppressed.append(finding.type.value)
                continue
            findings.append(finding)

        if not findings:
            return None

        value, severity = score(findings, self.settings)
        est_bytes = max((f.estimated_bytes for f in findings), default=0)
        return Alert(
            id=str(uuid.uuid4()),
            ts=event.event_time,
            user=event.user,
            host=event.host,
            event_id=event.event_id,
            score=value,
            severity=severity,
            estimated_bytes=est_bytes,
            findings=findings,
            event=event,
            suppressed=suppressed,
        )

    def _update(self, event: ExfilEvent) -> None:
        us = self.user_states.setdefault(event.user, UserWindowState())
        hs = self.host_states.setdefault(event.host, HostWindowState())

        if event.source_type is SourceType.FILE_EVENT:
            if event.action in {"access", "read", "copy"}:
                us.file_accesses.append(
                    (event.event_time, event.file_count, event.file_size, event.file_path)
                )
            if event.action in {"copy", "move", "create"}:
                target = event.dest_path or event.file_path
                if target:
                    us.staged_copies.append(
                        (event.event_time, parent_dir(target), event.file_count, event.file_size)
                    )
        elif event.source_type in {SourceType.PROXY_UPLOAD, SourceType.CLOUD_UPLOAD}:
            us.outbound_transfers.append((event.event_time, event.dest_domain, event.bytes_out))
            hs.outbound_transfers.append((event.event_time, event.dest_domain, event.bytes_out))
        elif event.source_type is SourceType.USB_EVENT and event.action in {"copy", "write"}:
            us.usb_copies.append(
                (event.event_time, event.file_count, event.bytes_out or event.file_size)
            )
