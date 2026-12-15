"""Per-source-IP attack timeline and multi-category campaign correlation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..config import Settings
from ..detection.engine import Alert
from ..schema.enums import FindingType, Severity, WafAction
from ..scoring.risk import severity_for


@dataclass
class TimelineStep:
    timestamp: datetime
    method: str
    endpoint: str
    categories: list[FindingType]
    waf_action: WafAction
    status: int
    score: int


@dataclass
class Campaign:
    id: str
    src_ip: str
    start_time: datetime
    end_time: datetime
    hosts: list[str]
    categories: list[FindingType]
    blocked_count: int
    allowed_count: int
    score: int
    severity: Severity
    timeline: list[TimelineStep] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.id,
            "src_ip": self.src_ip,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "hosts": self.hosts,
            "categories": [c.value for c in self.categories],
            "blocked_count": self.blocked_count,
            "allowed_count": self.allowed_count,
            "score": self.score,
            "severity": self.severity.value,
            "alert_ids": self.alert_ids,
            "timeline": [
                {
                    "timestamp": st.timestamp.isoformat(),
                    "method": st.method,
                    "endpoint": st.endpoint,
                    "categories": [c.value for c in st.categories],
                    "waf_action": st.waf_action.value,
                    "status": st.status,
                    "score": st.score,
                }
                for st in self.timeline
            ],
        }


def _make_campaign(cluster: list[Alert], settings: Settings) -> Campaign | None:
    cats: list[FindingType] = []
    hosts: set[str] = set()
    blocked = 0
    allowed = 0
    steps: list[TimelineStep] = []

    for a in cluster:
        hosts.add(a.host)
        if a.waf_action is WafAction.BLOCK:
            blocked += 1
        else:
            allowed += 1
        a_cats = [f.type for f in a.findings]
        for c in a_cats:
            if c not in cats:
                cats.append(c)
        steps.append(
            TimelineStep(
                timestamp=a.ts,
                method=a.method,
                endpoint=a.endpoint,
                categories=a_cats,
                waf_action=a.waf_action,
                status=a.status,
                score=a.score,
            )
        )

    if len(cluster) < 2 and len(cats) < 2:
        return None

    bonus = min(30, (len(cats) - 1) * 12) + (10 if allowed > 0 else 0)
    score = min(100, max(a.score for a in cluster) + bonus)
    return Campaign(
        id=str(uuid.uuid4()),
        src_ip=cluster[0].src_ip,
        start_time=cluster[0].ts,
        end_time=cluster[-1].ts,
        hosts=sorted(hosts),
        categories=cats,
        blocked_count=blocked,
        allowed_count=allowed,
        score=score,
        severity=severity_for(score, settings),
        timeline=steps,
        alert_ids=[a.id for a in cluster],
    )


def build_campaigns(alerts: list[Alert], settings: Settings) -> list[Campaign]:
    by_ip: dict[str, list[Alert]] = {}
    for a in sorted(alerts, key=lambda x: x.ts):
        by_ip.setdefault(a.src_ip, []).append(a)

    window = timedelta(minutes=settings.correlation_window_minutes)
    campaigns: list[Campaign] = []
    for ip_alerts in by_ip.values():
        cluster: list[Alert] = []
        for a in ip_alerts:
            if not cluster or (a.ts - cluster[0].ts) <= window:
                cluster.append(a)
            else:
                camp = _make_campaign(cluster, settings)
                if camp:
                    campaigns.append(camp)
                cluster = [a]
        if cluster:
            camp = _make_campaign(cluster, settings)
            if camp:
                campaigns.append(camp)
    return sorted(campaigns, key=lambda c: (-c.score, c.start_time))
