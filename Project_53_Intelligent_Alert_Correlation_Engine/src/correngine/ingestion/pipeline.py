"""Ingestion orchestration: read -> normalize -> validate -> fingerprint."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..config import get_settings
from ..schema.enums import SourceType
from ..schema.events import NormalizedEvent
from .normalizers import NORMALIZERS, NormalizationError
from .quarantine import Quarantine
from .readers import ReaderError, read_records, unwrap


@dataclass
class IngestReport:
    source_file: str
    total_lines: int = 0
    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0
    quarantine_file: str | None = None
    errors_by_reason: Counter = field(default_factory=Counter)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_file": self.source_file,
            "total_lines": self.total_lines,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "quarantined": self.quarantined,
            "quarantine_file": self.quarantine_file,
            "errors_by_reason": dict(self.errors_by_reason),
        }


class IngestionPipeline:
    """Stateful ingestion pipeline.

    Deduplication state is held for the lifetime of the pipeline, so the same
    pipeline can safely de-duplicate across multiple files in one run.
    """

    def __init__(self, *, dedupe: bool = True, strict: bool = False) -> None:
        self.dedupe = dedupe
        self.strict = strict
        self._seen: set[str] = set()

    def ingest_file(
        self,
        path: Path,
        *,
        source_override: SourceType | None = None,
        out: Path | None = None,
    ) -> tuple[IngestReport, list[NormalizedEvent]]:
        settings = get_settings()
        report = IngestReport(source_file=str(path))
        quarantine = Quarantine(settings.quarantine_dir)
        events: list[NormalizedEvent] = []

        sink = None
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            sink = out.open("w", encoding="utf-8")
        try:
            for line_number, line in read_records(path, settings.max_record_bytes):
                report.total_lines += 1
                event = self._process_line(
                    line, line_number, str(path), report, quarantine, source_override
                )
                if event is None:
                    continue
                events.append(event)
                if sink:
                    sink.write(event.to_jsonl() + "\n")
        finally:
            if sink:
                sink.close()

        report.quarantined = quarantine.count
        report.quarantine_file = str(quarantine.path) if quarantine.count else None
        return report, events

    def _process_line(
        self,
        line: str,
        line_number: int,
        source_file: str,
        report: IngestReport,
        quarantine: Quarantine,
        source_override: SourceType | None,
    ) -> NormalizedEvent | None:
        try:
            record, meta = unwrap(line)
            source_type = self._resolve_source(record, meta, source_override)
            normalizer = NORMALIZERS[source_type]
            payload = normalizer(record)
            event = NormalizedEvent(**payload)
        except ValidationError as exc:
            reason = "; ".join(
                f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
            )
            return self._reject(
                report,
                quarantine,
                source_file,
                line_number,
                line,
                ValueError(reason),
                reason_type="ValidationError",
            )
        except (json.JSONDecodeError, ReaderError, NormalizationError, KeyError, ValueError) as exc:
            return self._reject(report, quarantine, source_file, line_number, line, exc)

        if self.dedupe and event.fingerprint in self._seen:
            report.duplicates += 1
            return None
        self._seen.add(event.fingerprint)
        report.accepted += 1
        return event

    def _resolve_source(
        self, record: dict[str, Any], meta: dict[str, Any], override: SourceType | None
    ) -> SourceType:
        if override:
            return override
        for candidate in (
            meta.get("source"),
            record.get("source"),
            record.get("source_type"),
        ):
            if candidate:
                try:
                    return SourceType(str(candidate).lower())
                except ValueError as exc:
                    raise NormalizationError(f"unknown source type: {candidate!r}") from exc
        raise NormalizationError("no source type declared (envelope 'source' or --source)")

    def _reject(
        self,
        report: IngestReport,
        quarantine: Quarantine,
        source_file: str,
        line_number: int,
        line: str,
        exc: Exception,
        *,
        reason_type: str | None = None,
    ) -> None:
        error_name = reason_type or type(exc).__name__
        reason = f"{error_name}: {exc}"
        report.errors_by_reason[error_name] += 1
        quarantine.add(source_file, line_number, reason, line)
        if self.strict:
            raise RuntimeError(f"{source_file}:{line_number} -> {reason}") from exc
        return None
