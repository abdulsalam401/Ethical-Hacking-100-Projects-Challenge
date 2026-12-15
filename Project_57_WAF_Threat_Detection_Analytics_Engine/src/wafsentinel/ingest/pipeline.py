from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..parsers.waf import PARSERS, ParseError
from ..schema.enums import SourceType
from ..schema.events import WafEvent

log = logging.getLogger(__name__)


@dataclass
class IngestReport:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    errors: list[str] = field(default_factory=list)


def _normalize_payload(payload: dict[str, Any], default_source: SourceType | None) -> WafEvent:
    record = payload.get("record", payload)
    if not isinstance(record, dict):
        raise ParseError("record must be a JSON object")
    declared = (
        payload.get("source")
        or record.get("source")
        or record.get("source_type")
        or (default_source.value if default_source else None)
    )
    if not declared:
        raise ParseError("no source declared")
    source_type = SourceType(declared)
    return WafEvent(**PARSERS[source_type](record))


def ingest_file(path: Path, store, *, source: SourceType | None = None) -> IngestReport:
    report = IngestReport()
    seen: set[str] = set()
    content = path.read_text(encoding="utf-8")

    if path.suffix.lower() == ".json":
        try:
            loaded = json.loads(content)
        except json.JSONDecodeError as exc:
            report.rejected += 1
            report.errors.append(f"{path.name}:1 {type(exc).__name__}: {exc}")
            return report
        items = loaded if isinstance(loaded, list) else [loaded]
        for idx, item in enumerate(items, start=1):
            try:
                if not isinstance(item, dict):
                    raise ParseError("item must be a JSON object")
                event = _normalize_payload(item, source)
            except (ParseError, KeyError, ValueError, ValidationError) as exc:
                report.rejected += 1
                msg = f"{path.name}:{idx} {type(exc).__name__}: {exc}"
                report.errors.append(msg)
                log.warning("rejected %s", msg)
                continue
            if event.fingerprint in seen or not store.add_event(event):
                report.duplicates += 1
                continue
            seen.add(event.fingerprint)
            report.accepted += 1
        return report

    for line_no, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
            if not isinstance(payload, dict):
                raise ParseError("line must be a JSON object")
            event = _normalize_payload(payload, source)
        except (json.JSONDecodeError, ParseError, KeyError, ValueError, ValidationError) as exc:
            report.rejected += 1
            msg = f"{path.name}:{line_no} {type(exc).__name__}: {exc}"
            report.errors.append(msg)
            log.warning("rejected %s", msg)
            continue

        if event.fingerprint in seen or not store.add_event(event):
            report.duplicates += 1
            continue
        seen.add(event.fingerprint)
        report.accepted += 1
    return report
