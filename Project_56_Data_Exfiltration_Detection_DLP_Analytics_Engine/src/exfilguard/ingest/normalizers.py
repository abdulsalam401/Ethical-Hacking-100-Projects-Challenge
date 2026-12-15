from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from ..schema.enums import SensitivityLevel, SourceType


class NormalizationError(ValueError):
    pass


NORMALIZERS: dict[SourceType, Callable[[dict[str, Any]], dict[str, Any]]] = {}


def register(source_type: SourceType):
    def deco(fn):
        NORMALIZERS[source_type] = fn
        return fn

    return deco


def _require(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if record.get(key) not in (None, ""):
            return record[key]
    raise NormalizationError(f"missing: {'/'.join(keys)}")


def _sensitivity(raw: Any) -> SensitivityLevel:
    if not raw:
        return SensitivityLevel.UNKNOWN
    text = str(raw).strip().lower()
    if text in SensitivityLevel._value2member_map_:
        return SensitivityLevel(text)
    return SensitivityLevel.UNKNOWN


def _tags(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(x) for x in raw]
    return [x.strip() for x in str(raw).split(",") if x.strip()]


def _domain_from(record: dict[str, Any]) -> str | None:
    if record.get("dest_domain"):
        return str(record["dest_domain"])
    if record.get("domain"):
        return str(record["domain"])
    if record.get("query_domain"):
        return str(record["query_domain"])
    if record.get("url"):
        parsed = urlparse(str(record["url"]))
        if parsed.hostname:
            return parsed.hostname
    return None


def _base(record: dict[str, Any], source_type: SourceType, action: str) -> dict[str, Any]:
    return {
        "source_type": source_type,
        "source_name": str(record.get("source_name") or record.get("sensor") or source_type.value),
        "event_time": _require(record, "timestamp", "event_time", "ts"),
        "user": str(_require(record, "user", "username")),
        "host": str(_require(record, "host", "hostname")),
        "action": action,
        "sensitivity": _sensitivity(record.get("sensitivity") or record.get("label")),
        "content_tags": _tags(record.get("content_tags") or record.get("tags")),
        "raw": record,
    }


@register(SourceType.FILE_EVENT)
def file_event(record: dict[str, Any]) -> dict[str, Any]:
    action = str(_require(record, "action")).lower()
    if action not in {"access", "read", "create", "modify", "copy", "move", "write"}:
        raise NormalizationError(f"unsupported file action {action!r}")
    out = _base(record, SourceType.FILE_EVENT, action)
    out.update(
        {
            "file_path": str(_require(record, "file_path", "path")),
            "dest_path": record.get("dest_path"),
            "file_size": int(record.get("file_size") or record.get("size_bytes") or 0),
            "file_count": int(record.get("file_count") or 1),
        }
    )
    return out


@register(SourceType.ARCHIVE_EVENT)
def archive_event(record: dict[str, Any]) -> dict[str, Any]:
    out = _base(record, SourceType.ARCHIVE_EVENT, str(record.get("action") or "archive"))
    source_files = record.get("source_files") or []
    file_count = int(
        record.get("file_count") or (len(source_files) if isinstance(source_files, list) else 1)
    )
    out.update(
        {
            "file_path": str(_require(record, "archive_path", "file_path")),
            "file_size": int(record.get("archive_size") or record.get("file_size") or 0),
            "file_count": max(1, file_count),
            "tool": record.get("compression_tool") or record.get("tool"),
        }
    )
    return out


@register(SourceType.USB_EVENT)
def usb_event(record: dict[str, Any]) -> dict[str, Any]:
    action = str(_require(record, "action")).lower()
    if action not in {"mount", "copy", "write", "eject"}:
        raise NormalizationError(f"unsupported usb action {action!r}")
    size = int(record.get("file_size") or record.get("bytes_out") or 0)
    out = _base(record, SourceType.USB_EVENT, action)
    out.update(
        {
            "file_path": record.get("file_path"),
            "dest_path": record.get("dest_path"),
            "file_size": size,
            "bytes_out": size,
            "file_count": int(record.get("file_count") or 1),
            "device_id": str(_require(record, "device_id", "volume_serial")),
            "volume_label": record.get("volume_label"),
        }
    )
    return out


@register(SourceType.PROXY_UPLOAD)
def proxy_upload(record: dict[str, Any]) -> dict[str, Any]:
    domain = _domain_from(record)
    if not domain:
        raise NormalizationError("missing: dest_domain/url")
    bytes_out = int(_require(record, "bytes_out", "upload_bytes"))
    out = _base(record, SourceType.PROXY_UPLOAD, str(record.get("http_method") or "post").lower())
    out.update(
        {
            "dest_domain": domain,
            "url": record.get("url"),
            "bytes_out": bytes_out,
            "file_path": record.get("file_path") or record.get("file_name"),
            "file_size": int(record.get("file_size") or bytes_out),
        }
    )
    return out


@register(SourceType.CLOUD_UPLOAD)
def cloud_upload(record: dict[str, Any]) -> dict[str, Any]:
    domain = _domain_from(record)
    if not domain:
        raise NormalizationError("missing: dest_domain/url")
    bytes_out = int(_require(record, "bytes_out", "upload_bytes"))
    approved = record.get("approved_tenant")
    out = _base(record, SourceType.CLOUD_UPLOAD, str(record.get("action") or "upload").lower())
    out.update(
        {
            "provider": record.get("provider"),
            "dest_domain": domain,
            "url": record.get("url") or record.get("bucket_or_share"),
            "bytes_out": bytes_out,
            "file_path": record.get("file_path") or record.get("file_name"),
            "file_size": int(record.get("file_size") or bytes_out),
            "approved_tenant": None if approved is None else bool(approved),
        }
    )
    return out


@register(SourceType.DNS_QUERY)
def dns_query(record: dict[str, Any]) -> dict[str, Any]:
    qdom = str(_require(record, "query_domain", "dest_domain"))
    out = _base(record, SourceType.DNS_QUERY, "dns_query")
    out.update(
        {
            "dest_domain": qdom,
            "query_type": str(record.get("query_type") or "A").upper(),
            "bytes_out": int(record.get("bytes_out") or len(qdom)),
        }
    )
    return out
