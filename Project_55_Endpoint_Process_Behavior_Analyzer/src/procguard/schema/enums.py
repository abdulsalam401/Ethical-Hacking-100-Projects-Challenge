from __future__ import annotations

from enum import StrEnum


class OSPlatform(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    UNKNOWN = "unknown"


class SourceType(StrEnum):
    SYSMON_E1 = "sysmon_e1"
    LINUX_AUDITD = "linux_auditd"
    JSON_GENERIC = "json_generic"


class IntegrityLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    SYSTEM = "system"
    ROOT = "root"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingType(StrEnum):
    SUSPICIOUS_PARENT_CHILD = "suspicious_parent_child"
    POWERSHELL_ABUSE = "powershell_abuse"
    SCRIPT_INTERPRETER_ABUSE = "script_interpreter_abuse"
    LOLBIN_ABUSE = "lolbin_abuse"
    UNUSUAL_LOCATION = "unusual_location"
    SUSPICIOUS_PROCESS_CHAIN = "suspicious_process_chain"
    PERSISTENCE_EXECUTION = "persistence_execution"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    MASQUERADING = "masquerading"
