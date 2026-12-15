from ..schema.enums import FindingType

MAP = {
    FindingType.SQL_INJECTION: ["T1190"],
    FindingType.XSS: ["T1190", "T1059.007"],
    FindingType.PATH_TRAVERSAL: ["T1190", "T1083"],
    FindingType.REMOTE_FILE_INCLUSION: ["T1190", "T1105"],
    FindingType.SSRF: ["T1190", "T1090"],
    FindingType.COMMAND_INJECTION: ["T1059"],
    FindingType.API_ABUSE: ["T1190", "T1499"],
    FindingType.SCANNER_ACTIVITY: ["T1595.002", "T1595.003"],
    FindingType.HTTP_PROTOCOL_ABUSE: ["T1190", "T1499"],
}

TECHNIQUE_NAMES = {
    "T1059": "Command and Scripting Interpreter",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1083": "File and Directory Discovery",
    "T1090": "Proxy",
    "T1105": "Ingress Tool Transfer",
    "T1190": "Exploit Public-Facing Application",
    "T1499": "Endpoint Denial of Service",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
}


def techniques(finding_types: list[FindingType]) -> list[str]:
    return sorted({t for f in finding_types for t in MAP.get(f, [])})
