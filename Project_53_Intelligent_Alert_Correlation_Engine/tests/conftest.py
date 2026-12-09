from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES


@pytest.fixture
def tmp_quarantine(tmp_path, monkeypatch):
    from correngine.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "quarantine_dir", tmp_path / "q")
    return tmp_path / "q"


def envelope(source: str, **record) -> str:
    return json.dumps({"source": source, "record": record})


@pytest.fixture
def load_events(samples_dir, tmp_quarantine):
    def _load(*filenames: str):
        from correngine.ingestion.pipeline import IngestionPipeline

        pipeline = IngestionPipeline(dedupe=False)
        events = []
        for filename in filenames:
            report, file_events = pipeline.ingest_file(samples_dir / filename)
            assert report.quarantined == 0
            events.extend(file_events)
        return events

    return _load
