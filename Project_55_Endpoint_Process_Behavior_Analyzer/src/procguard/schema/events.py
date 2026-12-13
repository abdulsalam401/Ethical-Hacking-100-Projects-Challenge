"""Normalized endpoint process creation event."""

from __future__ import annotations

import hashlib
import json
import ntpath
import posixpath
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import IntegrityLevel, OSPlatform, SourceType


def _parse_ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        seconds = value / 1000 if value > 10_000_000_000 else value
        dt = datetime.fromtimestamp(seconds, tz=UTC)
    elif isinstance(value, str):
        text = value.strip()
        try:
            return _parse_ts(float(text))
        except ValueError:
            pass
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        raise ValueError(f"unsupported timestamp: {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def extract_basename(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.strip().strip('"').strip("'")
    if "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return ntpath.basename(cleaned).lower()
    return posixpath.basename(cleaned).lower()


class ProcessEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_time: datetime
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(UTC))

    source_type: SourceType
    source_name: str = Field(min_length=1)
    os: OSPlatform = OSPlatform.UNKNOWN
    host: str = Field(min_length=1)
    user: str = Field(min_length=1)

    pid: int = Field(ge=0)
    ppid: int = Field(ge=0)
    process_guid: str = ""
    parent_guid: str | None = None

    exe_path: str = Field(min_length=1)
    exe_name: str = ""
    cmdline: str = ""
    cwd: str | None = None

    parent_exe: str | None = None
    parent_name: str = ""
    parent_cmdline: str | None = None

    integrity_level: IntegrityLevel = IntegrityLevel.UNKNOWN
    sha256: str | None = None

    raw: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""

    _t = field_validator("event_time", "ingest_time", mode="before")(_parse_ts)

    @field_validator("host", "user")
    @classmethod
    def _lower_clean(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def _derive_fields(self) -> ProcessEvent:
        if not self.exe_name:
            self.exe_name = extract_basename(self.exe_path)
        if not self.parent_name and self.parent_exe:
            self.parent_name = extract_basename(self.parent_exe)
        if self.os is OSPlatform.UNKNOWN:
            if "\\" in self.exe_path or (len(self.exe_path) >= 2 and self.exe_path[1] == ":"):
                self.os = OSPlatform.WINDOWS
            elif self.exe_path.startswith("/"):
                self.os = OSPlatform.LINUX
        if not self.process_guid:
            self.process_guid = f"{self.host}:{self.pid}:{int(self.event_time.timestamp() * 1000)}"
        if not self.fingerprint:
            blob = json.dumps(
                [
                    self.source_type.value,
                    self.event_time.isoformat(),
                    self.host,
                    self.user,
                    self.pid,
                    self.ppid,
                    self.exe_path,
                    self.cmdline,
                    self.process_guid,
                ],
                separators=(",", ":"),
            )
            self.fingerprint = hashlib.sha256(blob.encode()).hexdigest()
        return self
