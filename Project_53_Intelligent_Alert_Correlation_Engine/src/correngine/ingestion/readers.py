"""Streaming readers for JSON and JSONL sources."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any


class ReaderError(ValueError):
    """Raised when an input file or record cannot be read safely."""


def read_records(path: Path, max_bytes: int) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, raw_line)`` for a ``.jsonl`` or ``.json`` file."""
    suffix = path.suffix.lower()
    if suffix not in {".json", ".jsonl", ".ndjson"}:
        raise ReaderError(f"unsupported extension: {suffix}")

    with path.open("r", encoding="utf-8") as handle:
        if suffix == ".json":
            text = handle.read()
            if len(text.encode()) > max_bytes * 64:
                raise ReaderError("JSON file too large; convert to JSONL")
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ReaderError(f"invalid JSON document: {exc}") from exc
            if not isinstance(payload, list):
                raise ReaderError("JSON root must be an array of envelopes")
            for index, item in enumerate(payload, start=1):
                yield index, json.dumps(item)
            return

        for line_number, line in enumerate(handle, start=1):
            if len(line.encode()) > max_bytes:
                yield line_number, json.dumps({"_oversize": True, "_line": line[:512]})
                continue
            if line.strip():
                yield line_number, line


def unwrap(line: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split an envelope into ``(record, meta)``. Also accepts bare records."""
    payload = json.loads(line)
    if not isinstance(payload, dict):
        raise ReaderError("record is not a JSON object")
    if "_oversize" in payload:
        raise ReaderError("record exceeds max_record_bytes")

    if "record" in payload:
        record = payload["record"]
        if not isinstance(record, dict):
            raise ReaderError("envelope 'record' is not an object")
        meta = {k: v for k, v in payload.items() if k != "record"}
    else:
        record, meta = payload, {}
    return record, meta
