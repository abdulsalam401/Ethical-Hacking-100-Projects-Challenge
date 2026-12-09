"""Per-source field mapping into the canonical schema.

Each normalizer takes one raw vendor record and returns normalized kwargs.
It raises :class:`NormalizationError` when a record cannot be mapped
confidently — the pipeline quarantines instead of fabricating values.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PureWindowsPath
from typing import Any

from ..config import criticality_for
from ..mapping.mitre import techniques_for
from ..schema.enums import EventCategory, Outcome, Severity, SourceType


class NormalizationError(ValueError):
    """Raised when a raw record cannot be mapped to the canonical schema."""


NORMALIZERS: dict[SourceType, Callable[[dict[str, Any]], dict[str, Any]]] = {}


def normalizer(source_type: SourceType):
    """Register a normalizer for a source type."""

    def register(fn):
        NORMALIZERS[source_type] = fn
        return fn

    return register


def _require(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    raise NormalizationError(f"missing required field(s): {'/'.join(keys)}")


def _hostname(value: str) -> str:
    return str(value).strip().lower()


def _source_name(record: dict[str, Any], source_type: SourceType) -> str:
    for key in ("sensor", "Channel", "provider", "source_name"):
        if record.get(key) not in (None, ""):
            return str(record[key])
    return source_type.value


def _techniques(
    record: dict[str, Any], source_type: SourceType, action: str, category: EventCategory
) -> list[str]:
    explicit = record.get("mitre_techniques")
    if isinstance(explicit, list) and explicit:
        return sorted({str(value) for value in explicit})
    return techniques_for(source_type.value, action, category)


def _base(
    record: dict[str, Any],
    source_type: SourceType,
    category: EventCategory,
    action: str,
    outcome: Outcome,
    severity: Severity,
) -> dict[str, Any]:
    host = _hostname(_require(record, "Computer", "host", "hostname", "dst_host", "dst_ip"))
    user = record.get("TargetUserName") or record.get("User") or record.get("user")
    if user and "\\" in str(user):
        domain, _, user = str(user).partition("\\")
    else:
        domain = record.get("TargetDomainName") or record.get("domain")
    host_ip = record.get("IpAddress")
    return {
        "source_type": source_type,
        "source_name": _source_name(record, source_type),
        "source_record_id": str(record.get("RecordID") or record.get("event_id") or "") or None,
        "event_time": _require(record, "TimeCreated", "UtcTime", "timestamp", "event_time"),
        "category": category,
        "action": action,
        "outcome": outcome,
        "severity": severity,
        "host": host,
        "host_ip": host_ip if host_ip not in ("-", "") else None,
        "asset_criticality": criticality_for(host),
        "user": user or None,
        "user_domain": domain or None,
        "raw": record,
        "mitre_techniques": _techniques(record, source_type, action, category),
    }


_WIN_SECURITY = {
    4624: ("logon_success", EventCategory.AUTHENTICATION, Outcome.SUCCESS, Severity.LOW),
    4625: ("logon_failure", EventCategory.AUTHENTICATION, Outcome.FAILURE, Severity.MEDIUM),
    4634: ("logoff", EventCategory.AUTHENTICATION, Outcome.SUCCESS, Severity.INFO),
    4648: ("explicit_credentials", EventCategory.AUTHENTICATION, Outcome.SUCCESS, Severity.MEDIUM),
    4672: ("special_privileges_assigned", EventCategory.PRIVILEGE, Outcome.SUCCESS, Severity.HIGH),
    4688: ("process_create", EventCategory.PROCESS, Outcome.SUCCESS, Severity.LOW),
    4720: ("user_created", EventCategory.PRIVILEGE, Outcome.SUCCESS, Severity.MEDIUM),
    4728: ("group_member_added", EventCategory.PRIVILEGE, Outcome.SUCCESS, Severity.MEDIUM),
    4732: ("group_member_added", EventCategory.PRIVILEGE, Outcome.SUCCESS, Severity.MEDIUM),
    7045: ("service_installed", EventCategory.PROCESS, Outcome.SUCCESS, Severity.HIGH),
}


@normalizer(SourceType.WINDOWS_SECURITY)
def normalize_windows_security(record: dict[str, Any]) -> dict[str, Any]:
    try:
        event_id = int(_require(record, "EventID"))
    except (TypeError, ValueError) as exc:
        raise NormalizationError(f"non-numeric EventID: {record.get('EventID')!r}") from exc
    if event_id not in _WIN_SECURITY:
        raise NormalizationError(f"unmapped Windows EventID {event_id}")

    action, category, outcome, severity = _WIN_SECURITY[event_id]
    out = _base(record, SourceType.WINDOWS_SECURITY, category, action, outcome, severity)
    source_ip = record.get("IpAddress")
    if source_ip not in (None, "", "-"):
        out["network"] = {"src_ip": source_ip}
    if event_id == 4688 and record.get("NewProcessName"):
        out["process"] = {
            "name": PureWindowsPath(str(record["NewProcessName"])).name,
            "pid": record.get("NewProcessId"),
            "cmdline": record.get("CommandLine"),
        }
    return out


_SYSMON = {
    1: ("process_create", EventCategory.PROCESS, Severity.LOW),
    3: ("network_connect", EventCategory.NETWORK, Severity.MEDIUM),
    7: ("image_load", EventCategory.PROCESS, Severity.INFO),
    11: ("file_create", EventCategory.FILE, Severity.LOW),
    13: ("registry_set", EventCategory.REGISTRY, Severity.LOW),
    22: ("dns_query", EventCategory.DNS, Severity.LOW),
}


@normalizer(SourceType.SYSMON)
def normalize_sysmon(record: dict[str, Any]) -> dict[str, Any]:
    try:
        event_id = int(_require(record, "EventID"))
    except (TypeError, ValueError) as exc:
        raise NormalizationError(f"non-numeric EventID: {record.get('EventID')!r}") from exc
    if event_id not in _SYSMON:
        raise NormalizationError(f"unmapped Sysmon EventID {event_id}")

    action, category, severity = _SYSMON[event_id]
    out = _base(record, SourceType.SYSMON, category, action, Outcome.UNKNOWN, severity)

    if event_id == 1:
        image = _require(record, "Image")
        hashes = str(record.get("Hashes") or "")
        sha = next(
            (h.split("=", 1)[1] for h in hashes.split(",") if h.upper().startswith("SHA256=")),
            None,
        )
        out["process"] = {
            "name": PureWindowsPath(str(image)).name,
            "pid": record.get("ProcessId"),
            "parent_name": PureWindowsPath(str(record.get("ParentImage") or "")).name or None,
            "parent_pid": record.get("ParentProcessId"),
            "cmdline": record.get("CommandLine"),
            "sha256": sha,
        }
    elif event_id == 3:
        out["network"] = {
            "src_ip": record.get("SourceIp"),
            "dst_ip": record.get("DestinationIp"),
            "src_port": record.get("SourcePort"),
            "dst_port": record.get("DestinationPort"),
            "protocol": record.get("Protocol"),
            "direction": "outbound",
        }
        out["process"] = {"name": PureWindowsPath(str(record.get("Image") or "unknown")).name}
    elif event_id == 22:
        out["network"] = {"domain": record.get("QueryName")}
        out["process"] = {"name": PureWindowsPath(str(record.get("Image") or "unknown")).name}
    elif event_id == 11:
        out["file"] = {"path": _require(record, "TargetFilename")}
    return out


_IDS_SEVERITY = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}
_IDS_CATEGORY = re.compile(r"scan|probe", re.IGNORECASE)


def _ids_severity(value: Any) -> Severity:
    try:
        return _IDS_SEVERITY.get(int(value), Severity.MEDIUM)
    except (TypeError, ValueError):
        return Severity.MEDIUM


@normalizer(SourceType.NETWORK_IDS)
def normalize_network_ids(record: dict[str, Any]) -> dict[str, Any]:
    signature = str(_require(record, "signature"))
    lowered = signature.lower()
    if _IDS_CATEGORY.search(signature):
        action = "port_scan"
    elif "beacon" in lowered:
        action = "c2_beacon"
    else:
        action = "ids_alert"

    out = _base(
        record,
        SourceType.NETWORK_IDS,
        EventCategory.NETWORK,
        action,
        Outcome.FAILURE if action == "port_scan" else Outcome.UNKNOWN,
        _ids_severity(record.get("severity", 2)),
    )
    out["host"] = _hostname(_require(record, "dst_host", "host", "dst_ip"))
    out["asset_criticality"] = criticality_for(out["host"])
    out["network"] = {
        "src_ip": record.get("src_ip"),
        "dst_ip": record.get("dst_ip"),
        "dst_port": record.get("dst_port"),
        "protocol": record.get("proto"),
        "direction": "inbound",
    }
    out["user"] = None
    return out


@normalizer(SourceType.EDR)
def normalize_edr(record: dict[str, Any]) -> dict[str, Any]:
    try:
        severity = Severity(str(record.get("severity", "high")).lower())
    except ValueError as exc:
        raise NormalizationError(f"invalid EDR severity: {record.get('severity')!r}") from exc

    out = _base(
        record,
        SourceType.EDR,
        EventCategory.MALWARE,
        "malware_detected",
        Outcome.SUCCESS,
        severity,
    )
    path = record.get("path")
    if path:
        out["file"] = {
            "path": path,
            "sha256": record.get("sha256"),
            "action": record.get("action"),
        }
    return out


@normalizer(SourceType.AUTH_LOG)
def normalize_auth_log(record: dict[str, Any]) -> dict[str, Any]:
    status = str(record.get("status", "")).lower()
    if status in {"success", "accepted", "ok"}:
        outcome = Outcome.SUCCESS
    elif status in {"failure", "failed", "denied", "invalid", "rejected"}:
        outcome = Outcome.FAILURE
    else:
        outcome = Outcome.UNKNOWN

    out = _base(
        record,
        SourceType.AUTH_LOG,
        EventCategory.AUTHENTICATION,
        "ssh_login" if record.get("service") == "sshd" else "logon",
        outcome,
        Severity.LOW if outcome is Outcome.SUCCESS else Severity.MEDIUM,
    )
    out["network"] = {"src_ip": record.get("src_ip")}
    return out


_SIEM_OUTCOMES = {o.value: o for o in Outcome}
_SIEM_SEVERITIES = {s.value: s for s in Severity}


@normalizer(SourceType.SIEM_EXPORT)
def normalize_siem_export(record: dict[str, Any]) -> dict[str, Any]:
    """Normalize a pre-flattened SIEM export with explicit category/action."""
    category_value = str(_require(record, "category", "event_category")).strip().lower()
    try:
        category = EventCategory(category_value)
    except ValueError as exc:
        raise NormalizationError(f"unknown SIEM category: {category_value!r}") from exc

    action = str(_require(record, "action", "event_action")).strip().lower().replace(" ", "_")
    outcome = _SIEM_OUTCOMES.get(
        str(record.get("outcome", "unknown")).strip().lower(), Outcome.UNKNOWN
    )
    severity = _SIEM_SEVERITIES.get(
        str(record.get("severity", "medium")).strip().lower(), Severity.MEDIUM
    )
    out = _base(record, SourceType.SIEM_EXPORT, category, action, outcome, severity)

    for key in ("process", "network", "file"):
        value = record.get(key)
        if isinstance(value, dict):
            out[key] = value
    return out
