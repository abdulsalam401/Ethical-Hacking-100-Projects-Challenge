from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ..schema.enums import IntegrityLevel, OSPlatform, SourceType


class NormalizationError(ValueError):
    pass


NORMALIZERS: dict[SourceType, Callable[[dict[str, Any]], dict[str, Any]]] = {}

_AUDIT_TS_RE = re.compile(r"audit\((\d+(?:\.\d+)?):(\d+)\)")
_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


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


def _parse_integrity(raw_val: Any, uid: Any = None) -> IntegrityLevel:
    if raw_val is not None:
        text = str(raw_val).strip().lower()
        for lvl in IntegrityLevel:
            if lvl.value == text:
                return lvl
    if uid is not None and str(uid).strip() == "0":
        return IntegrityLevel.ROOT
    return IntegrityLevel.UNKNOWN


def _extract_sha256(hashes: Any) -> str | None:
    if not hashes:
        return None
    for part in str(hashes).split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().upper() == "SHA256":
                return v.strip().lower()
    return None


def _build_cmdline(record: dict[str, Any], fallback_exe: str) -> str:
    if record.get("cmdline"):
        return str(record["cmdline"])
    if isinstance(record.get("argv"), list):
        return " ".join(str(x) for x in record["argv"])
    args = []
    idx = 0
    while f"a{idx}" in record:
        args.append(str(record[f"a{idx}"]))
        idx += 1
    if args:
        return " ".join(args)
    return fallback_exe


@register(SourceType.SYSMON_E1)
def sysmon_e1(record: dict[str, Any]) -> dict[str, Any]:
    event_id = int(_require(record, "EventID"))
    if event_id != 1:
        raise NormalizationError(f"unmapped Sysmon EventID {event_id}")
    exe_path = str(_require(record, "Image"))
    return {
        "source_type": SourceType.SYSMON_E1,
        "source_name": str(record.get("source_name") or "sysmon"),
        "os": OSPlatform.WINDOWS,
        "event_time": _require(record, "UtcTime", "TimeCreated", "timestamp"),
        "host": str(_require(record, "Computer", "host")),
        "user": str(_require(record, "User", "user")),
        "pid": int(_require(record, "ProcessId", "pid")),
        "ppid": int(_require(record, "ParentProcessId", "ppid")),
        "process_guid": str(record.get("ProcessGuid") or ""),
        "parent_guid": record.get("ParentProcessGuid"),
        "exe_path": exe_path,
        "cmdline": str(record.get("CommandLine") or exe_path),
        "cwd": record.get("CurrentDirectory"),
        "parent_exe": record.get("ParentImage"),
        "parent_cmdline": record.get("ParentCommandLine"),
        "integrity_level": _parse_integrity(record.get("IntegrityLevel")),
        "sha256": _extract_sha256(record.get("Hashes")) or record.get("sha256"),
        "raw": record,
    }


@register(SourceType.LINUX_AUDITD)
def linux_auditd(record: dict[str, Any]) -> dict[str, Any]:
    exe_path = str(_require(record, "exe", "exe_path"))
    ts = record.get("timestamp") or record.get("UtcTime")
    if ts is None and record.get("msg"):
        m = _AUDIT_TS_RE.search(str(record["msg"]))
        if m:
            ts = float(m.group(1))
    if ts is None:
        raise NormalizationError("missing: timestamp/msg")
    uid = record.get("uid")
    user = record.get("user") or ("root" if str(uid) == "0" else f"uid:{uid}")
    if user in (None, "uid:None"):
        raise NormalizationError("missing: user/uid")
    return {
        "source_type": SourceType.LINUX_AUDITD,
        "source_name": str(record.get("source_name") or "auditd"),
        "os": OSPlatform.LINUX,
        "event_time": ts,
        "host": str(_require(record, "host", "node")),
        "user": str(user),
        "pid": int(_require(record, "pid")),
        "ppid": int(_require(record, "ppid")),
        "process_guid": str(record.get("process_guid") or ""),
        "parent_guid": record.get("parent_guid"),
        "exe_path": exe_path,
        "cmdline": _build_cmdline(record, exe_path),
        "cwd": record.get("cwd"),
        "parent_exe": record.get("parent_exe") or record.get("pexe"),
        "parent_cmdline": record.get("parent_cmdline"),
        "integrity_level": _parse_integrity(record.get("integrity_level"), uid=uid),
        "sha256": record.get("sha256"),
        "raw": record,
    }


@register(SourceType.JSON_GENERIC)
def generic(record: dict[str, Any]) -> dict[str, Any]:
    exe_path = str(_require(record, "exe_path", "Image", "exe"))
    os_raw = str(record.get("os") or "unknown").lower()
    os_val = OSPlatform(os_raw) if os_raw in OSPlatform._value2member_map_ else OSPlatform.UNKNOWN
    return {
        "source_type": SourceType.JSON_GENERIC,
        "source_name": str(record.get("source_name") or "json_generic"),
        "os": os_val,
        "event_time": _require(record, "timestamp", "event_time", "UtcTime"),
        "host": str(_require(record, "host", "Computer")),
        "user": str(_require(record, "user", "User")),
        "pid": int(_require(record, "pid", "ProcessId")),
        "ppid": int(_require(record, "ppid", "ParentProcessId")),
        "process_guid": str(record.get("process_guid") or record.get("ProcessGuid") or ""),
        "parent_guid": record.get("parent_guid") or record.get("ParentProcessGuid"),
        "exe_path": exe_path,
        "cmdline": str(record.get("cmdline") or record.get("CommandLine") or exe_path),
        "cwd": record.get("cwd") or record.get("CurrentDirectory"),
        "parent_exe": record.get("parent_exe") or record.get("ParentImage"),
        "parent_cmdline": record.get("parent_cmdline") or record.get("ParentCommandLine"),
        "integrity_level": _parse_integrity(record.get("integrity_level")),
        "sha256": record.get("sha256"),
        "raw": record,
    }


def parse_auditd_line(line: str, default_host: str = "linux-endpoint") -> dict[str, Any] | None:
    """Parse a raw Linux auditd SYSCALL/EXECVE text line into an auditd record dict."""
    text = line.strip()
    if not text.startswith("type="):
        return None
    fields: dict[str, str] = {}
    for match in _KV_RE.finditer(text):
        key, val = match.group(1), match.group(2)
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[key] = val
    audit_match = _AUDIT_TS_RE.search(text)
    if not audit_match:
        return None
    fields.setdefault("host", fields.get("node", default_host))
    fields["timestamp"] = float(audit_match.group(1))
    fields["_audit_id"] = audit_match.group(2)
    return fields
