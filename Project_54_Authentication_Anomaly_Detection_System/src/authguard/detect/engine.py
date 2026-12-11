"""Detection orchestration with suppression and learning-mode gating."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..baseline.builder import Baseline
from ..config import Allowlist, Settings
from ..geo.geoip import GeoResolver
from ..schema.enums import AuthResult, FindingType, Severity
from ..schema.events import AuthEvent
from ..scoring import score
from .base import Context, Finding, IpState, UserState
from .detectors import BASELINE_GATED_DETECTORS, DETECTORS

_IP_SCOPED_SUPPRESSION = {FindingType.BRUTE_FORCE, FindingType.PASSWORD_SPRAY}


@dataclass
class Alert:
    id: str
    ts: datetime
    user: str
    src_ip: str
    event_id: str
    score: int
    severity: Severity
    findings: list[Finding]
    event: AuthEvent
    suppressed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.id,
            "timestamp": self.ts.isoformat(),
            "user": self.user,
            "src_ip": self.src_ip,
            "score": self.score,
            "severity": self.severity.value,
            "findings": [
                {"type": f.type.value, "reason": f.reason, "evidence": f.evidence}
                for f in self.findings
            ],
            "suppressed": self.suppressed,
        }


class Engine:
    def __init__(
        self,
        baselines: dict[str, Baseline],
        settings: Settings,
        allowlist: Allowlist,
        resolver: GeoResolver,
        *,
        learning_mode: bool = True,
    ) -> None:
        self.baselines = baselines
        self.settings = settings
        self.allowlist = allowlist
        self.resolver = resolver
        self.learning_mode = learning_mode
        self.user_states: dict[str, UserState] = {}
        self.ip_states: dict[str, IpState] = {}
        self._suppression: dict[tuple[str, str], datetime] = {}

    def _suppressed(self, entity: str, ftype: str, ts: datetime) -> bool:
        key = (entity, ftype)
        last_ts = self._suppression.get(key)
        window = timedelta(minutes=self.settings.suppression_minutes)
        if last_ts is not None and (ts - last_ts) < window:
            return True
        self._suppression[key] = ts
        return False

    def run(self, events: list[AuthEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda e: e.event_time):
            alert = self._process(event)
            if alert:
                alerts.append(alert)
            self._update(event)
        return alerts

    def _process(self, event: AuthEvent) -> Alert | None:
        base = self.baselines.get(event.user)
        if self.allowlist.user_fully_trusted(event.user):
            return None

        immature = not base or base.sample_count < self.settings.min_baseline_samples
        ctx = Context(
            event=event,
            baseline=base,
            user_state=self.user_states.setdefault(event.user, UserState()),
            ip_state=self.ip_states.setdefault(event.src_ip, IpState()),
            geo=self.resolver.lookup(event.src_ip),
            settings=self.settings,
            allowlist=self.allowlist,
        )

        findings: list[Finding] = []
        suppressed: list[str] = []
        for detector in DETECTORS:
            if self.learning_mode and immature and detector in BASELINE_GATED_DETECTORS:
                continue
            finding = detector(ctx)
            if not finding:
                continue
            entity = event.src_ip if finding.type in _IP_SCOPED_SUPPRESSION else event.user
            if self._suppressed(entity, finding.type.value, event.event_time):
                suppressed.append(finding.type.value)
                continue
            findings.append(finding)

        if not findings:
            return None

        value, severity = score(findings, self.settings)
        return Alert(
            id=str(uuid.uuid4()),
            ts=event.event_time,
            user=event.user,
            src_ip=event.src_ip,
            event_id=event.event_id,
            score=value,
            severity=severity,
            findings=findings,
            event=event,
            suppressed=suppressed,
        )

    def _update(self, event: AuthEvent) -> None:
        state = self.user_states.setdefault(event.user, UserState())
        ip_state = self.ip_states.setdefault(event.src_ip, IpState())
        if event.result is AuthResult.FAILURE:
            state.failures.append((event.event_time, event.src_ip))
            ip_state.attempts.append((event.event_time, event.user))
        else:
            state.last_success_time = event.event_time
            state.last_success_geo = self.resolver.lookup(event.src_ip)
