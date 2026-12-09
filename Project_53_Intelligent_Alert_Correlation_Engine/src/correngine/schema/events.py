"""Canonical normalized event model.

Every record, regardless of origin, lands in this shape. Validation is
deliberately strict: an event that cannot be confidently normalized is
quarantined rather than guessed at.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import AssetCriticality, EventCategory, Outcome, Severity, SourceType

_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# Identity fields that make two events "the same event". Volatile fields
# (event_id, ingest_time, raw) are excluded so replaying a file is idempotent.
FINGERPRINT_FIELDS = (
    "source_type",
    "event_time",
    "category",
    "action",
    "outcome",
    "host",
    "user",
    "process.name",
    "process.pid",
    "network.src_ip",
    "network.dst_ip",
    "network.dst_port",
    "file.path",
)


def _parse_timestamp(value: Any) -> datetime:
    """Accept ISO-8601, epoch seconds, and epoch milliseconds."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        seconds = value / 1000 if value > 10_000_000_000 else value
        dt = datetime.fromtimestamp(seconds, tz=UTC)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("timestamp is empty")
        if text.isdigit():
            return _parse_timestamp(int(text))
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        raise ValueError(f"unsupported timestamp type: {type(value).__name__}")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_ip(value: Any) -> str | None:
    """Validate and canonicalize IP addresses.

    Missing values and loopback addresses are represented as ``None`` so they
    do not become false correlation anchors across unrelated local events.
    """
    if value in (None, "", "-", "::1", "127.0.0.1"):
        return None
    try:
        return str(ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


class ProcessInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    pid: int | None = Field(default=None, ge=0)
    parent_name: str | None = None
    parent_pid: int | None = Field(default=None, ge=0)
    cmdline: str | None = None
    sha256: str | None = None
    signed: bool | None = None


class NetworkInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    direction: str | None = None
    domain: str | None = None

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _validate_ip(cls, value: Any) -> str | None:
        return _parse_ip(value)


class FileInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1)
    sha256: str | None = None
    action: str | None = None


class NormalizedEvent(BaseModel):
    """A single validated security event."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_time: datetime

    source_type: SourceType
    source_name: str = Field(min_length=1)
    source_record_id: str | None = None

    category: EventCategory
    action: str = Field(min_length=1)
    outcome: Outcome = Outcome.UNKNOWN
    severity: Severity = Severity.MEDIUM

    host: str = Field(min_length=1)
    host_ip: str | None = None
    asset_criticality: AssetCriticality = AssetCriticality.MEDIUM

    user: str | None = None
    user_domain: str | None = None

    process: ProcessInfo | None = None
    network: NetworkInfo | None = None
    file: FileInfo | None = None

    mitre_techniques: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)

    fingerprint: str = ""

    @field_validator("event_time", "ingest_time", mode="before")
    @classmethod
    def _validate_timestamp(cls, value: Any) -> datetime:
        return _parse_timestamp(value)

    @field_validator("host_ip", mode="before")
    @classmethod
    def _validate_host_ip(cls, value: Any) -> str | None:
        return _parse_ip(value)

    @field_validator("mitre_techniques")
    @classmethod
    def _check_techniques(cls, values: list[str]) -> list[str]:
        bad = [v for v in values if not _MITRE_RE.match(v)]
        if bad:
            raise ValueError(f"malformed ATT&CK technique IDs: {bad}")
        return sorted(set(values))

    @model_validator(mode="after")
    def _attach_fingerprint(self) -> NormalizedEvent:
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()
        return self

    def _identity(self) -> list[Any]:
        parts: list[Any] = []
        for field in FINGERPRINT_FIELDS:
            node: Any = self
            for chunk in field.split("."):
                node = getattr(node, chunk, None) if node is not None else None
            parts.append(node.isoformat() if isinstance(node, datetime) else node)
        return parts

    def compute_fingerprint(self) -> str:
        blob = json.dumps(self._identity(), separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode()).hexdigest()

    def to_jsonl(self) -> str:
        return json.dumps(self.model_dump(mode="json"), separators=(",", ":"))
