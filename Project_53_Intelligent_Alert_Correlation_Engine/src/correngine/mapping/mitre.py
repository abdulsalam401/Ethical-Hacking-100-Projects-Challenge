"""ATT&CK mapping and incident tactic rollups."""

from __future__ import annotations

from ..schema.enums import EventCategory

# (source_type, action) -> techniques
ACTION_MAP: dict[tuple[str, str], list[str]] = {
    ("windows_security", "logon_failure"): ["T1110"],
    ("windows_security", "special_privileges_assigned"): ["T1078"],
    ("windows_security", "group_member_added"): ["T1098"],
    ("windows_security", "service_installed"): ["T1543.003"],
    ("sysmon", "process_create"): ["T1059"],
    ("sysmon", "network_connect"): ["T1071"],
    ("sysmon", "dns_query"): ["T1071.004"],
    ("network_ids", "port_scan"): ["T1046"],
    ("network_ids", "c2_beacon"): ["T1071"],
    ("edr", "malware_detected"): ["T1204"],
    ("auth_log", "ssh_login"): ["T1078"],
    ("auth_log", "logon"): ["T1078"],
}

CATEGORY_FALLBACK: dict[EventCategory, list[str]] = {
    EventCategory.AUTHENTICATION: ["T1078"],
    EventCategory.PRIVILEGE: ["T1068"],
}

# Conservative tactic context for the techniques this project emits.
TACTIC_BY_TECHNIQUE: dict[str, str] = {
    "T1046": "Discovery",
    "T1059": "Execution",
    "T1068": "Privilege Escalation",
    "T1071": "Command and Control",
    "T1071.004": "Command and Control",
    "T1078": "Persistence / Privilege Escalation",
    "T1098": "Persistence / Privilege Escalation",
    "T1110": "Credential Access",
    "T1204": "Execution",
    "T1543.003": "Persistence",
}


def techniques_for(source_type: str, action: str, category: EventCategory) -> list[str]:
    """Return sorted, de-duplicated ATT&CK IDs for a normalized action.

    A direct action mapping wins; otherwise a conservative category fallback
    provides context without asserting a specific intrusion technique.
    """
    mapped = ACTION_MAP.get((source_type, action))
    if mapped is None:
        mapped = CATEGORY_FALLBACK.get(category, [])
    return sorted(set(mapped))


def tactics_for(techniques: list[str]) -> list[str]:
    """Map technique IDs to high-level ATT&CK tactics."""
    return sorted({TACTIC_BY_TECHNIQUE[t] for t in techniques if t in TACTIC_BY_TECHNIQUE})
