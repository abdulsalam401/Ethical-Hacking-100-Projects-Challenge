from __future__ import annotations

from correngine.correlation import CorrelationEngine
from correngine.schema.enums import AssetCriticality, Severity


def incident_for(result, rule_id: str):
    matches = [incident for incident in result.incidents if incident.rule_id == rule_id]
    assert len(matches) == 1
    return matches[0]


def test_brute_force_followed_by_success(load_events):
    result = CorrelationEngine().correlate(load_events("01_failed_then_success.jsonl"))

    assert result.incident_count == 1
    incident = incident_for(result, "brute_force_then_success")
    assert incident.event_count == 6
    assert incident.severity is Severity.HIGH
    assert incident.confidence >= 90
    assert incident.confidence_label == "high"
    assert incident.priority == "P2 High"
    assert {"T1110", "T1078"} <= set(incident.mitre_techniques)
    assert incident.entities.hosts == ["ws-fin-014.corp.local"]
    assert incident.entities.users == ["j.rivera"]
    assert incident.entities.src_ips == ["203.0.113.44"]
    assert incident.first_seen < incident.last_seen
    assert [entry.event_time for entry in incident.timeline] == sorted(
        entry.event_time for entry in incident.timeline
    )


def test_repeated_hostile_ip_incident(load_events):
    result = CorrelationEngine().correlate(load_events("02_repeated_hostile_ip.jsonl"))

    assert result.incident_count == 1
    incident = incident_for(result, "repeated_hostile_ip")
    assert incident.event_count == 5
    assert len(incident.entities.hosts) == 4
    assert incident.entities.src_ips == ["198.51.100.23"]
    assert "T1046" in incident.mitre_techniques
    assert "T1110" in incident.mitre_techniques
    assert "Discovery" in incident.mitre_tactics


def test_malware_then_beacon_incident(load_events):
    result = CorrelationEngine().correlate(load_events("03_malware_then_beacon.jsonl"))

    assert result.incident_count == 1
    incident = incident_for(result, "malware_then_beacon")
    assert incident.event_count == 5
    assert incident.severity is Severity.CRITICAL
    assert incident.priority == "P1 Critical"
    assert incident.confidence == 99.0
    assert {"T1204", "T1071", "T1059"} <= set(incident.mitre_techniques)
    assert incident.entities.files
    assert any("invoice_2026.exe" in path for path in incident.entities.files)


def test_privilege_burst_incident(load_events):
    result = CorrelationEngine().correlate(load_events("04_privilege_chain.jsonl"))

    assert result.incident_count == 1
    incident = incident_for(result, "privilege_burst")
    assert incident.event_count == 4
    assert incident.asset_criticality is AssetCriticality.CRITICAL
    assert incident.entities.users == ["svc_backup"]
    assert {"T1078", "T1098"} <= set(incident.mitre_techniques)


def test_persistent_activity_incident(load_events):
    result = CorrelationEngine().correlate(load_events("05_persistent_activity.jsonl"))

    assert result.incident_count == 1
    incident = incident_for(result, "persistent_network_activity")
    assert incident.event_count == 5
    assert incident.entities.dst_ips == ["91.219.236.14"]
    assert incident.mitre_techniques == ["T1071"]


def test_benign_activity_produces_no_incident(load_events):
    result = CorrelationEngine().correlate(load_events("06_benign_noise.jsonl"))
    assert result.events_processed == 5
    assert result.incident_count == 0
    assert result.incidents == []


def test_combined_scenarios_are_ranked(load_events):
    events = load_events(
        "01_failed_then_success.jsonl",
        "02_repeated_hostile_ip.jsonl",
        "03_malware_then_beacon.jsonl",
        "04_privilege_chain.jsonl",
        "05_persistent_activity.jsonl",
        "06_benign_noise.jsonl",
        "08_siem_export.jsonl",
    )
    result = CorrelationEngine().correlate(events)

    assert result.events_processed == 32
    assert result.unique_events == 32
    assert result.incident_count == 5
    assert set(result.rule_counts) == {
        "brute_force_then_success",
        "repeated_hostile_ip",
        "malware_then_beacon",
        "privilege_burst",
        "persistent_network_activity",
    }
    scores = [incident.priority_score for incident in result.incidents]
    assert scores == sorted(scores, reverse=True)
    assert result.incidents[0].priority == "P1 Critical"


def test_duplicate_alerts_are_suppressed_before_correlation(load_events):
    events = load_events("09_duplicate_alerts.jsonl")
    result = CorrelationEngine().correlate(events)

    assert result.events_processed == 8
    assert result.unique_events == 6
    assert result.duplicate_events_suppressed == 2
    assert len(result.duplicate_groups) == 2
    assert {group.count for group in result.duplicate_groups} == {2}
    assert result.incident_count == 1
    assert result.incidents[0].event_count == 6


def test_duplicate_groups_are_deterministic(load_events):
    events = load_events("09_duplicate_alerts.jsonl")
    first = CorrelationEngine().correlate(events)
    second = CorrelationEngine().correlate(events)
    assert first.incidents[0].incident_id == second.incidents[0].incident_id
    assert [group.fingerprint for group in first.duplicate_groups] == [
        group.fingerprint for group in second.duplicate_groups
    ]


def test_duplicate_retention_mode_keeps_events(load_events):
    result = CorrelationEngine(dedupe=False).correlate(load_events("09_duplicate_alerts.jsonl"))
    assert result.events_processed == 8
    assert result.unique_events == 8
    assert result.duplicate_events_suppressed == 0
    assert result.duplicate_groups == []


def test_priority_components_are_explainable(load_events):
    incident = CorrelationEngine().correlate(
        load_events("01_failed_then_success.jsonl")
    ).incidents[0]
    assert len(incident.score_components) == 4
    assert round(sum(item.points for item in incident.score_components), 2) == (
        incident.priority_score
    )
    assert len(incident.confidence_components) == 5
    assert incident.confidence == round(
        sum(item.points for item in incident.confidence_components), 1
    )
