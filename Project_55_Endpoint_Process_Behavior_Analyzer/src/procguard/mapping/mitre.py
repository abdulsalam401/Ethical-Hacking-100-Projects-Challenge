from ..schema.enums import FindingType

MAP = {
    FindingType.SUSPICIOUS_PARENT_CHILD: ["T1059", "T1204.002"],
    FindingType.POWERSHELL_ABUSE: ["T1059.001", "T1027"],
    FindingType.SCRIPT_INTERPRETER_ABUSE: ["T1059.004", "T1059.006"],
    FindingType.LOLBIN_ABUSE: ["T1218", "T1105"],
    FindingType.UNUSUAL_LOCATION: ["T1204", "T1036"],
    FindingType.SUSPICIOUS_PROCESS_CHAIN: ["T1059", "T1082"],
    FindingType.PERSISTENCE_EXECUTION: ["T1547.001", "T1053.005"],
    FindingType.PRIVILEGE_ESCALATION: ["T1548", "T1003"],
    FindingType.MASQUERADING: ["T1036.005"],
}

TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading",
    "T1036.005": "Masquerading: Match Legitimate Name or Location",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1059.006": "Command and Scripting Interpreter: Python",
    "T1082": "System Information Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1204": "User Execution",
    "T1204.002": "User Execution: Malicious File",
    "T1218": "System Binary Proxy Execution",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys",
    "T1548": "Abuse Elevation Control Mechanism",
}


def techniques(finding_types: list[FindingType]) -> list[str]:
    return sorted({t for f in finding_types for t in MAP.get(f, [])})
