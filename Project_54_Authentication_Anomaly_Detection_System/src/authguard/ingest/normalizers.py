from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ..schema.enums import AuthMethod, AuthResult, SourceType


class NormalizationError(ValueError):
    pass


NORMALIZERS: dict[SourceType, Callable[[dict[str, Any]], dict[str, Any]]] = {}

_SSH_SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\S+(?:\s+\d+\s+\d{2}:\d{2}:\d{2})?)\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<verb>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)"
)


def register(source_type: SourceType):
    def deco(fn):
        NORMALIZERS[source_type] = fn
        return fn

    return deco


def _require(record: dict, *keys: str) -> Any:
    for key in keys:
        if record.get(key) not in (None, ""):
            return record[key]
    raise NormalizationError(f"missing: {'/'.join(keys)}")


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "success"}:
        return True
    if text in {"false", "0", "no", "failure", ""}:
        return False
    raise NormalizationError(f"invalid boolean value: {value!r}")


def _envelope(
    record: dict,
    source_type: SourceType,
    user: str,
    ip: str,
    ts: Any,
    result: AuthResult,
    method: AuthMethod = AuthMethod.UNKNOWN,
) -> dict[str, Any]:
    return {
        "source_type": source_type,
        "source_name": str(record.get("source_name") or record.get("sensor") or source_type.value),
        "event_time": ts,
        "user": user,
        "user_domain": record.get("user_domain") or record.get("TargetDomainName"),
        "src_ip": ip,
        "host": record.get("host") or record.get("Computer") or record.get("WorkstationName"),
        "result": result,
        "method": method,
        "device_id": record.get("device_id") or None,
        "user_agent": record.get("user_agent") or None,
        "failure_reason": record.get("failure_reason") or record.get("Status") or None,
        "raw": record,
    }


@register(SourceType.WINDOWS_SECURITY)
def windows(record: dict) -> dict[str, Any]:
    event_id = int(_require(record, "EventID"))
    if event_id == 4624:
        result = AuthResult.SUCCESS
    elif event_id == 4625:
        result = AuthResult.FAILURE
    else:
        raise NormalizationError(f"unmapped EventID {event_id}")
    pkg = str(record.get("AuthenticationPackageName") or "").lower()
    method = AuthMethod.KERBEROS if "kerberos" in pkg else AuthMethod.NTLM
    return _envelope(
        record,
        SourceType.WINDOWS_SECURITY,
        _require(record, "TargetUserName"),
        _require(record, "IpAddress"),
        _require(record, "TimeCreated"),
        result,
        method,
    )


@register(SourceType.SSH_LOG)
def ssh(record: dict) -> dict[str, Any]:
    status = str(_require(record, "status")).lower()
    if status == "accepted":
        status = "success"
    elif status == "failed":
        status = "failure"
    if status not in {"success", "failure"}:
        raise NormalizationError(f"bad status {status!r}")
    method_raw = str(record.get("method") or "").lower()
    method = AuthMethod.SSH_KEY if method_raw == "publickey" else AuthMethod.PASSWORD
    return _envelope(
        record,
        SourceType.SSH_LOG,
        _require(record, "user"),
        _require(record, "src_ip"),
        _require(record, "timestamp"),
        AuthResult(status),
        method,
    )


@register(SourceType.WEB_IDP)
def web_idp(record: dict) -> dict[str, Any]:
    if "success" not in record:
        raise NormalizationError("missing: success")
    ok = _parse_bool(record["success"])
    method_raw = str(record.get("method") or "password").lower()
    method = (
        AuthMethod(method_raw)
        if method_raw in AuthMethod._value2member_map_
        else AuthMethod.PASSWORD
    )
    return _envelope(
        record,
        SourceType.WEB_IDP,
        _require(record, "user"),
        _require(record, "src_ip"),
        _require(record, "timestamp"),
        AuthResult.SUCCESS if ok else AuthResult.FAILURE,
        method,
    )


@register(SourceType.JSON_GENERIC)
def generic(record: dict) -> dict[str, Any]:
    return _envelope(
        record,
        SourceType.JSON_GENERIC,
        _require(record, "user"),
        _require(record, "src_ip"),
        _require(record, "timestamp"),
        AuthResult(str(_require(record, "result")).lower()),
        AuthMethod(str(record.get("method") or "unknown").lower()),
    )


def parse_ssh_syslog(line: str) -> dict[str, Any] | None:
    """Parse an ISO-timestamped sshd syslog line into an ssh_log record dict."""
    match = _SSH_SYSLOG_RE.match(line.strip())
    if not match:
        return None
    return {
        "timestamp": match.group("timestamp"),
        "user": match.group("user"),
        "src_ip": match.group("src_ip"),
        "status": "success" if match.group("verb") == "Accepted" else "failure",
        "method": match.group("method"),
    }
