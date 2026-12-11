from ..schema.enums import FindingType

MAP = {
    FindingType.BRUTE_FORCE: ["T1110.001"],
    FindingType.PASSWORD_SPRAY: ["T1110.003"],
    FindingType.SUCCESS_AFTER_FAILURES: ["T1110", "T1078"],
    FindingType.IMPOSSIBLE_TRAVEL: ["T1078", "T1133"],
    FindingType.UNUSUAL_TIME: ["T1078"],
    FindingType.NEW_DEVICE: ["T1078"],
    FindingType.NEW_IP: ["T1133"],
    FindingType.UNUSUAL_COUNTRY: ["T1133"],
}

TECHNIQUE_NAMES = {
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1133": "External Remote Services",
}


def techniques(finding_types: list[FindingType]) -> list[str]:
    return sorted({t for f in finding_types for t in MAP.get(f, [])})
