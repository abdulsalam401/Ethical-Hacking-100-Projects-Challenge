"""Closed vocabularies for the normalized event model."""

from __future__ import annotations

from enum import StrEnum


class SourceType(StrEnum):
    WINDOWS_SECURITY = "windows_security"
    SYSMON = "sysmon"
    NETWORK_IDS = "network_ids"
    EDR = "edr"
    AUTH_LOG = "auth_log"
    SIEM_EXPORT = "siem_export"


class EventCategory(StrEnum):
    AUTHENTICATION = "authentication"
    PROCESS = "process"
    NETWORK = "network"
    FILE = "file"
    PRIVILEGE = "privilege"
    MALWARE = "malware"
    DNS = "dns"
    REGISTRY = "registry"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetCriticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
