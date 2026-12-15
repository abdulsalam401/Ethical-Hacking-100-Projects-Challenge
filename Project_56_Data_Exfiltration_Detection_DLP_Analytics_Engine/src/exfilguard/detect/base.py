from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from ..baseline.builder import EntityBaseline
from ..config import Allowlist, Settings
from ..schema.enums import FindingType
from ..schema.events import ExfilEvent


@dataclass
class Finding:
    type: FindingType
    reason: str
    evidence: dict
    estimated_bytes: int = 0
    weight: int = 0


@dataclass
class UserWindowState:
    file_accesses: deque = field(default_factory=lambda: deque(maxlen=1024))
    staged_copies: deque = field(default_factory=lambda: deque(maxlen=512))
    outbound_transfers: deque = field(default_factory=lambda: deque(maxlen=512))
    usb_copies: deque = field(default_factory=lambda: deque(maxlen=512))


@dataclass
class HostWindowState:
    outbound_transfers: deque = field(default_factory=lambda: deque(maxlen=1024))


@dataclass
class Context:
    event: ExfilEvent
    user_baseline: EntityBaseline | None
    host_baseline: EntityBaseline | None
    user_state: UserWindowState
    host_state: HostWindowState
    settings: Settings
    allowlist: Allowlist

    @property
    def is_sensitive(self) -> bool:
        if self.event.sensitivity.value in self.settings.sensitive_labels:
            return True
        return bool(set(self.event.content_tags) & set(self.settings.sensitive_tags))


class Detector(Protocol):
    def __call__(self, ctx: Context) -> Finding | None: ...


def cutoff_time(ts: datetime, minutes: int) -> datetime:
    from datetime import timedelta

    return ts - timedelta(minutes=minutes)
