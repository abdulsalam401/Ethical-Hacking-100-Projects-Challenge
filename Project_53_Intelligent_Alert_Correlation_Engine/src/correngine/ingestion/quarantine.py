"""Durable store for records that failed ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path


class Quarantine:
    """Append-only JSONL quarantine.

    The file is created lazily so clean ingests do not leave empty artifacts.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        self.path = self.directory / f"quarantine-{stamp}.jsonl"
        self.count = 0

    def add(self, source_file: str, line_number: int, reason: str, raw: str) -> None:
        entry = {
            "quarantined_at": datetime.now(UTC).isoformat(),
            "source_file": source_file,
            "line_number": line_number,
            "reason": reason,
            "raw": raw[:4096],
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
        self.count += 1
