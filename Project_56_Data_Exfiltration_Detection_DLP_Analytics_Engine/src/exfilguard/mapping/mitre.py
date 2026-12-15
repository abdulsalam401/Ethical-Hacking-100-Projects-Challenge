from ..schema.enums import FindingType

MAP = {
    FindingType.BULK_COLLECTION: ["T1005", "T1119"],
    FindingType.DATA_STAGING: ["T1074.001"],
    FindingType.ARCHIVE_PREPARATION: ["T1560.001"],
    FindingType.UNUSUAL_OUTBOUND_TRANSFER: ["T1041", "T1048"],
    FindingType.SENSITIVE_DATA_MOVEMENT: ["T1005", "T1048"],
    FindingType.CLOUD_STORAGE_MISUSE: ["T1567.002"],
    FindingType.REMOVABLE_MEDIA_COPY: ["T1052.001"],
    FindingType.MULTI_STAGE_EXFILTRATION: ["T1074.001", "T1560.001", "T1041"],
}

TECHNIQUE_NAMES = {
    "T1005": "Data from Local System",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1052.001": "Exfiltration Over USB",
    "T1074.001": "Data Staged: Local Data Staging",
    "T1119": "Automated Collection",
    "T1560.001": "Archive Collected Data: Archive via Utility",
    "T1567.002": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
}


def techniques(finding_types: list[FindingType]) -> list[str]:
    return sorted({t for f in finding_types for t in MAP.get(f, [])})
