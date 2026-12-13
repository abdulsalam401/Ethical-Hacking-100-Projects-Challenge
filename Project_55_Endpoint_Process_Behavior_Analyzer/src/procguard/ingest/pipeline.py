from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..schema.enums import SourceType
from ..schema.events import ProcessEvent
from .normalizers import NORMALIZERS, NormalizationError, parse_auditd_line


@dataclass
class IngestReport:
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    errors: list[str] = field(default_factory=list)


def _normalize_payload(payload: dict[str, Any], default_source: SourceType | None) -> ProcessEvent:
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
    return ProcessEvent(**NORMALIZERS[source_type](record))


def _merge_raw_auditd_lines(lines: list[str]) -> list[tuple[int, dict[str, Any]]]:
    """Merge paired SYSCALL + EXECVE + CWD auditd records sharing the same audit ID."""
    grouped: dict[str, tuple[int, dict[str, Any]]] = {}
    ordered_ids: list[str] = []
    bad_rows: list[tuple[int, dict[str, Any]]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        parsed = parse_auditd_line(raw_line)
        if parsed is None:
            bad_rows.append((line_no, {"_unparsed": raw_line}))
            continue
        audit_id = parsed["_audit_id"]
        if audit_id not in grouped:
            grouped[audit_id] = (line_no, dict(parsed))
            ordered_ids.append(audit_id)
        else:
            _, acc = grouped[audit_id]
            for k, v in parsed.items():
                if k not in acc or k.startswith("a") or k in {"exe", "cwd", "cmdline"}:
                    acc[k] = v

    merged = [grouped[aid] for aid in ordered_ids]
    return merged + bad_rows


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

    raw_lines = [ln for ln in content.splitlines() if ln.strip()]
    is_raw_auditd = (
        source is SourceType.LINUX_AUDITD
        and raw_lines
        and not raw_lines[0].lstrip().startswith("{")
    )
    if is_raw_auditd:
        for line_no, rec in _merge_raw_auditd_lines(raw_lines):
            try:
                if "_unparsed" in rec:
                    raise NormalizationError("unrecognized auditd log line")
                event = _normalize_payload(
                    {"source": SourceType.LINUX_AUDITD.value, "record": rec}, source
                )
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

    for line_no, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue
        try:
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
