from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..schema.enums import SourceType
from ..schema.events import AuthEvent
from .normalizers import NORMALIZERS, NormalizationError, parse_ssh_syslog


@dataclass
class IngestReport:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    errors: list[str] = field(default_factory=list)


def _normalize_payload(
    payload: dict[str, Any], default_source: SourceType | None
) -> AuthEvent:
    record = payload.get("record", payload)
    if not isinstance(record, dict):
        raise NormalizationError("record must be a JSON object")
    declared = (
        payload.get("source")
        or record.get("source")
        or record.get("source_type")
        or (default_source.value if default_source else None)
    )
    if not declared:
        raise NormalizationError("no source declared")
    source_type = SourceType(declared)
    return AuthEvent(**NORMALIZERS[source_type](record))


def _iter_csv_rows(text: str) -> list[tuple[int, dict[str, Any]]]:
    reader = csv.DictReader(io.StringIO(text))
    return [
        (idx, {k: v for k, v in row.items() if v != ""})
        for idx, row in enumerate(reader, start=2)
    ]


def ingest_file(path: Path, store, *, source: SourceType | None = None) -> IngestReport:
    report = IngestReport()
    seen: set[str] = set()
    content = path.read_text(encoding="utf-8")

    if path.suffix.lower() == ".csv":
        items: list[tuple[int, dict[str, Any]]] = _iter_csv_rows(content)
        for line_no, row in items:
            try:
                event = _normalize_payload(row, source)
            except (NormalizationError, KeyError, ValueError, ValidationError) as exc:
                report.rejected += 1
                report.errors.append(f"{path.name}:{line_no} {type(exc).__name__}: {exc}")
                continue
            if event.fingerprint in seen or not store.add_event(event):
                report.duplicates += 1
                continue
            seen.add(event.fingerprint)
            report.accepted += 1
        return report

    if path.suffix.lower() == ".json":
        try:
            loaded = json.loads(content)
        except json.JSONDecodeError as exc:
            report.rejected += 1
            report.errors.append(f"{path.name}:1 {type(exc).__name__}: {exc}")
            return report
        records = loaded if isinstance(loaded, list) else [loaded]
        for idx, item in enumerate(records, start=1):
            try:
                if not isinstance(item, dict):
                    raise NormalizationError("item must be a JSON object")
                event = _normalize_payload(item, source)
            except (NormalizationError, KeyError, ValueError, ValidationError) as exc:
                report.rejected += 1
                report.errors.append(f"{path.name}:{idx} {type(exc).__name__}: {exc}")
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
            if source is SourceType.SSH_LOG and not line.lstrip().startswith("{"):
                parsed = parse_ssh_syslog(line)
                if parsed is None:
                    raise NormalizationError("unrecognized sshd log line")
                payload: dict[str, Any] = {"source": SourceType.SSH_LOG.value, "record": parsed}
            else:
                payload = json.loads(line)
                if not isinstance(payload, dict):
                    raise NormalizationError("line must be a JSON object")
            event = _normalize_payload(payload, source)
        except (
            json.JSONDecodeError,
            NormalizationError,
            KeyError,
            ValueError,
            ValidationError,
        ) as exc:
            report.rejected += 1
            report.errors.append(f"{path.name}:{line_no} {type(exc).__name__}: {exc}")
            continue

        if event.fingerprint in seen or not store.add_event(event):
            report.duplicates += 1
            continue
        seen.add(event.fingerprint)
        report.accepted += 1
    return report
