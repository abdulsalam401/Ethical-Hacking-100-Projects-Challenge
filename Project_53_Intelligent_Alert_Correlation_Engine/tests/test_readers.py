from __future__ import annotations

import pytest

from correngine.ingestion.readers import ReaderError, read_records, unwrap


def test_unsupported_extension(tmp_path):
    path = tmp_path / "x.csv"
    path.write_text("a,b")
    with pytest.raises(ReaderError):
        list(read_records(path, 1024))


def test_non_object_record():
    with pytest.raises(ReaderError):
        unwrap("[1,2,3]")


def test_oversize_line_is_quarantinable(tmp_path):
    path = tmp_path / "big.jsonl"
    path.write_text('{"source":"x","record":{"a":"' + ("a" * 100) + '"}}\n')
    records = list(read_records(path, 32))
    assert len(records) == 1
    with pytest.raises(ReaderError):
        unwrap(records[0][1])


def test_unwrap_bare_record():
    record, meta = unwrap('{"host":"h","event_time":"2026-12-08T00:00:00Z"}')
    assert record["host"] == "h"
    assert meta == {}
