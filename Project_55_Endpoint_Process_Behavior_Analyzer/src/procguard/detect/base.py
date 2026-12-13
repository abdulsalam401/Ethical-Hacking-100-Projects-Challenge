from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..baseline.builder import HostBaseline
from ..config import Allowlist, Settings
from ..schema.enums import FindingType
from ..schema.events import ProcessEvent
from ..tree.builder import ProcessNode


@dataclass
class Finding:
    type: FindingType
    reason: str
    evidence: dict
    weight: int = 0


@dataclass
class ProcessContext:
    event: ProcessEvent
    node: ProcessNode
    ancestors: list[ProcessNode]
    descendants: list[ProcessNode]
    baseline: HostBaseline | None
    settings: Settings
    allowlist: Allowlist

    @property
    def lineage_names(self) -> list[str]:
        return [a.event.exe_name for a in self.ancestors] + [self.event.exe_name]


class Detector(Protocol):
    def __call__(self, ctx: ProcessContext) -> Finding | None: ...
