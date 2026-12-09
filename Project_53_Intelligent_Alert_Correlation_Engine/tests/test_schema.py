from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from correngine.schema.enums import AssetCriticality, EventCategory, SourceType
from correngine.schema.events import NormalizedEvent


def make_event(**overrides):
    payload = {
        "event_time": "2026-12-08T03:14:02.441Z",
        "source_type": SourceType.WINDOWS_SECURITY,
        "source_name": "Security",
        "category": EventCategory.AUTHENTICATION,
        "action": "logon_failure",
        "host": "ws-fin-014.corp.local",
    }
    payload.update(overrides)
    return NormalizedEvent(**payload)


def test_naive_timestamp_becomes_utc():
    event = make_event(event_time=datetime(2026, 12, 8, 3, 14, 2))
    assert event.event_time.tzinfo is UTC


def test_epoch_millis_accepted():
    event = make_event(event_time=1_765_163_642_441)
    assert event.event_time.tzinfo is UTC
    assert event.event_time.year in {2025, 2026}


def test_invalid_ip_rejected():
    with pytest.raises(ValidationError):
        make_event(host_ip="999.1.1.1")


def test_loopback_normalized_to_none():
    assert make_event(host_ip="127.0.0.1").host_ip is None


def test_technique_format_enforced():
    with pytest.raises(ValidationError):
        make_event(mitre_techniques=["T1110", "BAD"])


def test_fingerprint_stable_and_order_independent():
    a = make_event(mitre_techniques=["T1110", "T1078"])
    b = make_event(mitre_techniques=["T1078", "T1110"])
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint == a.compute_fingerprint()


def test_fingerprint_differs_by_host():
    assert make_event().fingerprint != make_event(host="ws-fin-022.corp.local").fingerprint


def test_fingerprint_differs_by_time():
    assert (
        make_event().fingerprint
        != make_event(event_time="2026-12-08T03:14:02.442Z").fingerprint
    )


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        make_event(surprise="x")


def test_asset_criticality_defaults_to_medium():
    assert make_event().asset_criticality is AssetCriticality.MEDIUM
