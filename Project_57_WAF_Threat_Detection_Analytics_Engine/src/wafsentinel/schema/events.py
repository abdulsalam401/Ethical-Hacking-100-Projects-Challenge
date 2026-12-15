"""Normalized Web Application Firewall security event."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .enums import SourceType, WafAction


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


def _parse_ip(value: Any) -> str:
    try:
        return str(ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"invalid IP: {value!r}") from exc


class WafEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_time: datetime
    ingest_time: datetime = Field(default_factory=lambda: datetime.now(UTC))

    source_type: SourceType
    source_name: str = Field(min_length=1)

    src_ip: str
    method: str = Field(min_length=1)
    uri: str = Field(min_length=1)
    query: str = ""
    endpoint: str = ""
    host: str = Field(min_length=1)

    user_agent: str = ""
    status: int = Field(default=200, ge=100, le=599)

    waf_action: WafAction = WafAction.UNKNOWN
    rule_id: str | None = None
    rule_message: str | None = None
    body: str = ""
    headers: dict[str, str] = Field(default_factory=dict)

    raw: dict[str, Any] = Field(default_factory=dict)
    fingerprint: str = ""

    _t = field_validator("event_time", "ingest_time", mode="before")(_parse_ts)
    _i = field_validator("src_ip", mode="before")(_parse_ip)

    @field_validator("method")
    @classmethod
    def _upper_method(cls, value: str) -> str:
        return value.strip().upper()

    @field_validator("host")
    @classmethod
    def _lower_host(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def _derive_fields(self) -> WafEvent:
        if "?" in self.uri and not self.query:
            path_part, query_part = self.uri.split("?", 1)
            self.query = query_part
        else:
            path_part = self.uri.split("?", 1)[0]
        if not self.endpoint:
            self.endpoint = path_part or "/"
        if not self.fingerprint:
            blob = json.dumps(
                [
                    self.source_type.value,
                    self.event_time.isoformat(),
                    self.src_ip,
                    self.host,
                    self.method,
                    self.uri,
                    self.query,
                    self.status,
                    self.waf_action.value,
                    self.rule_id,
                    self.body,
                ],
                separators=(",", ":"),
            )
            self.fingerprint = hashlib.sha256(blob.encode()).hexdigest()
        return self
