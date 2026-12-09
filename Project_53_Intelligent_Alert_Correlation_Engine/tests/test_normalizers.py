from __future__ import annotations

import pytest

from correngine.ingestion.normalizers import NORMALIZERS, NormalizationError
from correngine.schema.enums import EventCategory, Outcome, SourceType


def test_all_declared_sources_have_normalizers():
    assert set(NORMALIZERS) == set(SourceType)


def test_windows_4625_maps_to_brute_force_technique():
    out = NORMALIZERS[SourceType.WINDOWS_SECURITY](
        {
            "EventID": 4625,
            "TimeCreated": "2026-12-08T03:14:02Z",
            "Computer": "WS-FIN-014.corp.local",
            "Channel": "Security",
            "TargetUserName": "j.rivera",
            "TargetDomainName": "CORP",
            "IpAddress": "203.0.113.44",
        }
    )
    assert out["action"] == "logon_failure"
    assert out["outcome"] == Outcome.FAILURE
    assert "T1110" in out["mitre_techniques"]
    assert out["user"] == "j.rivera"
    assert out["user_domain"] == "CORP"


def test_sysmon_process_extracts_basename_and_hash():
    out = NORMALIZERS[SourceType.SYSMON](
        {
            "EventID": 1,
            "UtcTime": "2026-12-08T14:31:01Z",
            "Computer": "WS-FIN-014",
            "Image": "C:\\Temp\\invoice_2026.exe",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "Hashes": "SHA256=ABCDEF",
        }
    )
    assert out["process"]["name"] == "invoice_2026.exe"
    assert out["process"]["parent_name"] == "explorer.exe"
    assert out["process"]["sha256"] == "ABCDEF"
    assert out["source_name"] == "sysmon"


def test_sysmon_network_marks_outbound():
    out = NORMALIZERS[SourceType.SYSMON](
        {
            "EventID": 3,
            "UtcTime": "2026-12-08T14:31:14Z",
            "Computer": "WS-FIN-014",
            "Image": "C:\\Temp\\a.exe",
            "DestinationIp": "185.199.110.153",
            "DestinationPort": 8443,
        }
    )
    assert out["network"]["direction"] == "outbound"
    assert out["process"]["name"] == "a.exe"
    assert "T1071" in out["mitre_techniques"]


def test_edr_uses_source_fallback_and_file_context():
    out = NORMALIZERS[SourceType.EDR](
        {
            "timestamp": "2026-12-08T14:31:02Z",
            "host": "ws-fin-014.corp.local",
            "severity": "high",
            "threat": "Trojan:Win32/Emotet",
            "path": "C:\\Temp\\invoice.exe",
            "action": "Quarantined",
        }
    )
    assert out["source_name"] == "edr"
    assert out["file"]["action"] == "Quarantined"
    assert "T1204" in out["mitre_techniques"]


def test_network_ids_uses_destination_host_for_asset_context():
    out = NORMALIZERS[SourceType.NETWORK_IDS](
        {
            "timestamp": "2026-12-08T09:02:27Z",
            "sensor": "ids-01",
            "src_ip": "198.51.100.23",
            "dst_ip": "10.20.1.10",
            "dst_host": "jump-01.corp.local",
            "dst_port": 22,
            "signature": "ET SCAN SSH brute force attempt",
            "severity": 1,
        }
    )
    assert out["host"] == "jump-01.corp.local"
    assert out["asset_criticality"].value == "high"
    assert out["action"] == "port_scan"
    assert "T1046" in out["mitre_techniques"]


def test_siem_export_preserves_explicit_technique():
    out = NORMALIZERS[SourceType.SIEM_EXPORT](
        {
            "timestamp": "2026-12-08T18:41:12Z",
            "sensor": "siem-export",
            "host": "fs-01.corp.local",
            "category": "process",
            "action": "process_create",
            "outcome": "success",
            "severity": "high",
            "mitre_techniques": ["T1059.001"],
        }
    )
    assert out["category"] == EventCategory.PROCESS
    assert out["mitre_techniques"] == ["T1059.001"]


def test_auth_log_status():
    out = NORMALIZERS[SourceType.AUTH_LOG](
        {
            "timestamp": "2026-12-08T08:12:44Z",
            "sensor": "vpn-gw-01",
            "host": "vpn-gw-01.corp.local",
            "service": "sshd",
            "user": "d.almeida",
            "src_ip": "203.0.113.9",
            "status": "failure",
        }
    )
    assert out["action"] == "ssh_login"
    assert out["outcome"] == Outcome.FAILURE


def test_unmapped_windows_event_raises():
    with pytest.raises(NormalizationError):
        NORMALIZERS[SourceType.WINDOWS_SECURITY](
            {
                "EventID": 9999,
                "TimeCreated": "2026-12-08T00:00:00Z",
                "Computer": "h",
                "Channel": "Security",
            }
        )


def test_missing_host_raises():
    with pytest.raises(NormalizationError):
        NORMALIZERS[SourceType.EDR](
            {"timestamp": "2026-12-08T00:00:00Z", "severity": "high", "threat": "x"}
        )


def test_invalid_siem_category_raises():
    with pytest.raises(NormalizationError):
        NORMALIZERS[SourceType.SIEM_EXPORT](
            {
                "timestamp": "2026-12-08T00:00:00Z",
                "host": "h",
                "category": "not-a-category",
                "action": "x",
            }
        )
