"""Detection orchestration with process-tree context and alert suppression."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..baseline.builder import HostBaseline
from ..config import Allowlist, Settings
from ..schema.enums import Severity
from ..schema.events import ProcessEvent
from ..scoring import score
from ..tree.builder import ProcessForest, build_process_forest
from .base import Finding, ProcessContext
from .detectors import DETECTORS


@dataclass
class Alert:
    id: str
    ts: datetime
    host: str
    user: str
    exe_name: str
    pid: int
    event_id: str
    score: int
    severity: Severity
    findings: list[Finding]
    event: ProcessEvent
    lineage: list[str] = field(default_factory=list)
    process_tree_ascii: str = ""
    process_tree: dict = field(default_factory=dict)
    suppressed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.id,
            "timestamp": self.ts.isoformat(),
            "host": self.host,
            "user": self.user,
            "exe_name": self.exe_name,
            "exe_path": self.event.exe_path,
            "cmdline": self.event.cmdline,
            "pid": self.pid,
            "ppid": self.event.ppid,
            "parent_name": self.event.parent_name,
            "integrity": self.event.integrity_level.value,
            "score": self.score,
            "severity": self.severity.value,
            "lineage": self.lineage,
            "findings": [
                {"type": f.type.value, "reason": f.reason, "evidence": f.evidence}
                for f in self.findings
            ],
            "process_tree": self.process_tree,
            "suppressed": self.suppressed,
        }


class Engine:
    def __init__(
        self,
        baselines: dict[str, HostBaseline],
        settings: Settings,
        allowlist: Allowlist,
    ) -> None:
        self.baselines = baselines
        self.settings = settings
        self.allowlist = allowlist
        self._suppression: dict[tuple[str, str, str], datetime] = {}

    def _suppressed(self, host: str, exe_name: str, ftype: str, ts: datetime) -> bool:
        key = (host, exe_name, ftype)
        last_ts = self._suppression.get(key)
        window = timedelta(minutes=self.settings.suppression_minutes)
        if last_ts is not None and (ts - last_ts) < window:
            return True
        self._suppression[key] = ts
        return False

    def run(
        self,
        events: list[ProcessEvent],
        *,
        forest: ProcessForest | None = None,
    ) -> tuple[list[Alert], ProcessForest]:
        tree_forest = forest or build_process_forest(events)
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda e: (e.event_time, e.pid)):
            alert = self._process(event, tree_forest)
            if alert:
                alerts.append(alert)
        return alerts, tree_forest

    def _process(self, event: ProcessEvent, forest: ProcessForest) -> Alert | None:
        if self.allowlist.user_trusted(event.user):
            return None

        node = forest.get(event.event_id)
        if node is None:
            return None
        ancestors = forest.ancestors(event.event_id)
        descendants = forest.descendants(event.event_id)

        ctx = ProcessContext(
            event=event,
            node=node,
            ancestors=ancestors,
            descendants=descendants,
            baseline=self.baselines.get(event.host),
            settings=self.settings,
            allowlist=self.allowlist,
        )

        findings: list[Finding] = []
        suppressed: list[str] = []
        for detector in DETECTORS:
            finding = detector(ctx)
            if not finding:
                continue
            if self._suppressed(event.host, event.exe_name, finding.type.value, event.event_time):
                suppressed.append(finding.type.value)
                continue
            findings.append(finding)

        if not findings:
            return None

        value, severity = score(findings, self.settings)
        root_node = forest.root_of(event.event_id) or node
        return Alert(
            id=str(uuid.uuid4()),
            ts=event.event_time,
            host=event.host,
            user=event.user,
            exe_name=event.exe_name,
            pid=event.pid,
            event_id=event.event_id,
            score=value,
            severity=severity,
            findings=findings,
            event=event,
            lineage=ctx.lineage_names,
            process_tree_ascii=forest.render_ascii(root_node, highlight_event_id=event.event_id),
            process_tree=forest.to_dict(root_node, highlight_event_id=event.event_id),
            suppressed=suppressed,
        )
