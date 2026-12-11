"""Normalized authentication event."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import AuthMethod, AuthResult, SourceType


def _ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        seconds = value / 1000 if value > 10_000_000_000 else value
        dt = datetime.fromtimestamp(seconds, tz=UTC)
    elif isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return _ts(int(text))
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        raise ValueError(f"unsupported timestamp: {type(value).__name__}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _ip(value: Any) -> str:
    try:
        return str(ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"invalid IP: {value!r}") from exc


class AuthEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_time: datetime
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(UTC))

    source_type: SourceType
    source_name: str = Field(min_length=1)

    user: str = Field(min_length=1)
    user_domain: str | None = None
    src_ip: str
    host: str | None = None

    result: AuthResult
    method: AuthMethod = AuthMethod.UNKNOWN
    failure_reason: str | None = None

    device_id: str | None = None
    user_agent: str | None = None

    raw: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""

    _t = field_validator("event_time", "ingest_time", mode="before")(_ts)
    _i = field_validator("src_ip", mode="before")(_ip)

    @field_validator("user")
    @classmethod
    def _normalize_user(cls, value: str) -> str:
        return value.split("\\")[-1].split("@")[0].lower()

    @model_validator(mode="after")
    def _fingerprint(self) -> AuthEvent:
        if not self.fingerprint:
            blob = json.dumps(
                [
                    self.source_type.value,
                    self.event_time.isoformat(),
                    self.user,
                    self.src_ip,
                    self.result.value,
                    self.device_id,
                    self.host,
                ],
                separators=(",", ":"),
            )
            self.fingerprint = hashlib.sha256(blob.encode()).hexdigest()
        return self

    @property
    def device_key(self) -> str:
        """Stable device identity; falls back to UA, then IP."""
        material = self.device_id or self.user_agent or self.src_ip
        return hashlib.sha256(material.encode()).hexdigest()[:16]
