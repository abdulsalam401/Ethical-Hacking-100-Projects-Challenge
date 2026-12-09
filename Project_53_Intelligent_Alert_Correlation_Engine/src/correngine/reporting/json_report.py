"""Structured JSON investigation report generation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..correlation.models import CorrelationResult


def write_json_report(
    result: CorrelationResult,
    path: Path,
    *,
    ingestion_reports: list[dict[str, Any]] | None = None,
) -> Path:
    """Write the complete correlation result as an auditable JSON report."""
    payload = result.model_dump(mode="json")
    payload["report_type"] = "soc_incident_correlation"
    if ingestion_reports:
        payload["ingestion_reports"] = ingestion_reports
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path
