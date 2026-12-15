from __future__ import annotations

from enum import StrEnum


class SourceType(StrEnum):
    FILE_EVENT = "file_event"
    ARCHIVE_EVENT = "archive_event"
    USB_EVENT = "usb_event"
    PROXY_UPLOAD = "proxy_upload"
    CLOUD_UPLOAD = "cloud_upload"
    DNS_QUERY = "dns_query"


class SensitivityLevel(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingType(StrEnum):
    BULK_COLLECTION = "bulk_collection"
    DATA_STAGING = "data_staging"
    ARCHIVE_PREPARATION = "archive_preparation"
    UNUSUAL_OUTBOUND_TRANSFER = "unusual_outbound_transfer"
    SENSITIVE_DATA_MOVEMENT = "sensitive_data_movement"
    CLOUD_STORAGE_MISUSE = "cloud_storage_misuse"
    REMOVABLE_MEDIA_COPY = "removable_media_copy"
    MULTI_STAGE_EXFILTRATION = "multi_stage_exfiltration"


class ExfilStage(StrEnum):
    COLLECTION = "collection"
    STAGING = "staging"
    ARCHIVE = "archive"
    TRANSFER = "transfer"
