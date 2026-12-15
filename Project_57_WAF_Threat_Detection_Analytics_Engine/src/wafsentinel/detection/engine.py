"""WAF detection engine with allowlisting, contextual scoring, and deduplication."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..analytics.baseline import AppBaseline
from ..config import Allowlist, Settings
from ..schema.enums import Severity, WafAction
from ..schema.events import WafEvent
from ..scoring.risk import score_findings
from .base import Context, Finding, IpWindowState
from .detectors import DETECTORS


@dataclass
class Alert:
    id: str
    ts: datetime
    src_ip: str
    host: str
    method: str
    endpoint: str
    waf_action: WafAction
    status: int
    event_id: str
    score: int
    severity: Severity
    findings: list[Finding]
    event: WafEvent
    suppressed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.id,
            "timestamp": self.ts.isoformat(),
            "src_ip": self.src_ip,
            "host": self.host,
            "method": self.method,
            "endpoint": self.endpoint,
            "uri": self.event.uri,
            "status": self.status,
            "waf_action": self.waf_action.value,
            "rule_id": self.event.rule_id,
            "rule_message": self.event.rule_message,
            "user_agent": self.event.user_agent,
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
        baselines: dict[str, AppBaseline],
        settings: Settings,
        allowlist: Allowlist,
    ) -> None:
        self.baselines = baselines
        self.settings = settings
        self.allowlist = allowlist
        self.ip_states: dict[str, IpWindowState] = {}
        self._suppression: dict[tuple[str, str, str], datetime] = {}

    def _suppressed(self, src_ip: str, host: str, ftype: str, ts: datetime) -> bool:
        key = (src_ip, host, ftype)
        last_ts = self._suppression.get(key)
        window = timedelta(minutes=self.settings.suppression_minutes)
        if last_ts is not None and (ts - last_ts) < window:
            return True
        self._suppression[key] = ts
        return False

    def run(self, events: list[WafEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda e: e.event_time):
            alert = self._process(event)
            if alert:
                alerts.append(alert)
            self._update(event)
        return alerts

    def _process(self, event: WafEvent) -> Alert | None:
        if self.allowlist.ip_trusted(event.src_ip):
            return None

        ctx = Context(
            event=event,
            app_baseline=self.baselines.get(f"app:{event.host}"),
            ip_baseline=self.baselines.get(f"ip:{event.src_ip}"),
            ip_state=self.ip_states.setdefault(event.src_ip, IpWindowState()),
            settings=self.settings,
            allowlist=self.allowlist,
        )

        findings: list[Finding] = []
        suppressed: list[str] = []
        for detector in DETECTORS:
            finding = detector(ctx)
            if not finding:
                continue
            if self._suppressed(event.src_ip, event.host, finding.type.value, event.event_time):
                suppressed.append(finding.type.value)
                continue
            findings.append(finding)

        if not findings:
            return None

        value, severity = score_findings(findings, event, self.settings)
        return Alert(
            id=str(uuid.uuid4()),
            ts=event.event_time,
            src_ip=event.src_ip,
            host=event.host,
            method=event.method,
            endpoint=event.endpoint,
            waf_action=event.waf_action,
            status=event.status,
            event_id=event.event_id,
            score=value,
            severity=severity,
            findings=findings,
            event=event,
            suppressed=suppressed,
        )

    def _update(self, event: WafEvent) -> None:
        state = self.ip_states.setdefault(event.src_ip, IpWindowState())
        state.requests.append(event.event_time)
        ep_low = event.endpoint.lower()
        is_probe = any(ep_low.startswith(p) for p in self.settings.sensitive_probe_paths)
        if is_probe or event.status in {403, 404}:
            state.probed_paths.append((event.event_time, ep_low))
