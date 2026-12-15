"""Normalized data-exfiltration and DLP telemetry event."""

from __future__ import annotations

import hashlib
import json
import math
import ntpath
import posixpath
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import SensitivityLevel, SourceType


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


def extract_filename(path: str | None) -> str | None:
    if not path:
        return None
    cleaned = path.strip()
    if "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return ntpath.basename(cleaned)
    return posixpath.basename(cleaned)


def parent_dir(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.strip().lower()
    if "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        d = ntpath.dirname(cleaned)
        return d if d.endswith("\\") else f"{d}\\"
    d = posixpath.dirname(cleaned)
    return d if d.endswith("/") else f"{d}/"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class ExfilEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_time: datetime
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(UTC))

    source_type: SourceType
    source_name: str = Field(min_length=1)

    user: str = Field(min_length=1)
    host: str = Field(min_length=1)
    action: str = Field(min_length=1)

    file_path: str | None = None
    dest_path: str | None = None
    file_name: str | None = None
    file_size: int = Field(default=0, ge=0)
    file_count: int = Field(default=1, ge=1)

    sensitivity: SensitivityLevel = SensitivityLevel.UNKNOWN
    content_tags: list[str] = Field(default_factory=list)

    dest_domain: str | None = None
    url: str | None = None
    bytes_out: int = Field(default=0, ge=0)
    provider: str | None = None
    approved_tenant: bool | None = None

    device_id: str | None = None
    volume_label: str | None = None
    tool: str | None = None
    query_type: str | None = None
    dns_entropy: float | None = None

    raw: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""

    _t = field_validator("event_time", "ingest_time", mode="before")(_parse_ts)

    @field_validator("user")
    @classmethod
    def _normalize_user(cls, value: str) -> str:
        return value.split("\\")[-1].split("@")[0].strip().lower()

    @field_validator("host", "action")
    @classmethod
    def _normalize_lower(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("dest_domain")
    @classmethod
    def _normalize_domain(cls, value: str | None) -> str | None:
        return value.strip().lower().rstrip(".") if value else None

    @field_validator("content_tags")
    @classmethod
    def _normalize_tags(cls, value: list[str]) -> list[str]:
        return sorted({t.strip().lower() for t in value if t and t.strip()})

    @model_validator(mode="after")
    def _derive_fields(self) -> ExfilEvent:
        if not self.file_name:
            self.file_name = extract_filename(self.file_path or self.dest_path)
        if (
            self.source_type is SourceType.DNS_QUERY
            and self.dest_domain
            and self.dns_entropy is None
        ):
            parts = self.dest_domain.split(".")
            sub = parts[0] if len(parts) > 2 else self.dest_domain
            self.dns_entropy = round(shannon_entropy(sub), 3)
        if not self.fingerprint:
            blob = json.dumps(
                [
                    self.source_type.value,
                    self.event_time.isoformat(),
                    self.user,
                    self.host,
                    self.action,
                    self.file_path,
                    self.dest_path,
                    self.dest_domain,
                    self.bytes_out,
                    self.file_size,
                    self.device_id,
                ],
                separators=(",", ":"),
            )
            self.fingerprint = hashlib.sha256(blob.encode()).hexdigest()
        return self
