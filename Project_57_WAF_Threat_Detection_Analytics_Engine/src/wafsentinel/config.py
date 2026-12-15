from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .schema.enums import FindingType

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "default.json"
DEFAULT_ALLOWLIST = ROOT / "data" / "allowlist.json"


@dataclass(frozen=True)
class Settings:
    window_minutes: int = 10
    correlation_window_minutes: int = 60
    min_baseline_samples: int = 15
    api_burst_min_requests: int = 20
    api_rate_multiplier: float = 3.5
    scanner_min_paths: int = 5
    max_uri_length: int = 1024
    suppression_minutes: int = 15
    blocked_score_multiplier: float = 0.85
    allowed_success_bonus: int = 10
    sensitive_probe_paths: tuple[str, ...] = ()
    scanner_user_agents: tuple[str, ...] = ()
    weights: dict[FindingType, int] = field(default_factory=dict)
    severity_bands: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        source = Path(os.getenv("WAFSENTINEL_CONFIG", path or DEFAULT_CONFIG))
        data = json.loads(source.read_text(encoding="utf-8"))
        weights = {FindingType(k): v for k, v in data.pop("weights", {}).items()}
        return cls(
            window_minutes=data.get("window_minutes", 10),
            correlation_window_minutes=data.get("correlation_window_minutes", 60),
            min_baseline_samples=data.get("min_baseline_samples", 15),
            api_burst_min_requests=data.get("api_burst_min_requests", 20),
            api_rate_multiplier=data.get("api_rate_multiplier", 3.5),
            scanner_min_paths=data.get("scanner_min_paths", 5),
            max_uri_length=data.get("max_uri_length", 1024),
            suppression_minutes=data.get("suppression_minutes", 15),
            blocked_score_multiplier=data.get("blocked_score_multiplier", 0.85),
            allowed_success_bonus=data.get("allowed_success_bonus", 10),
            sensitive_probe_paths=tuple(
                x.lower() for x in data.get("sensitive_probe_paths", ())
            ),
            scanner_user_agents=tuple(x.lower() for x in data.get("scanner_user_agents", ())),
            weights=weights,
            severity_bands=data.get("severity_bands", {}),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.load()


class Allowlist:
    def __init__(self, payload: dict) -> None:
        self.trusted_ips = {ipaddress.ip_network(x) for x in payload.get("trusted_ips", [])}
        self.approved_external_domains = {
            d.lower() for d in payload.get("approved_external_domains", [])
        }
        self.endpoint_exemptions: dict[str, set[str]] = {
            k.lower(): {ft.lower() for ft in v}
            for k, v in payload.get("endpoint_exemptions", {}).items()
        }

    @classmethod
    def load(cls, path: Path | None = None) -> Allowlist:
        source = Path(os.getenv("WAFSENTINEL_ALLOWLIST", path or DEFAULT_ALLOWLIST))
        return cls(json.loads(source.read_text(encoding="utf-8")) if source.exists() else {})

    def ip_trusted(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in self.trusted_ips)

    def domain_approved(self, domain: str) -> bool:
        low = domain.lower()
        return any(low == d or low.endswith(f".{d}") for d in self.approved_external_domains)

    def endpoint_exempt(self, endpoint: str, ftype: FindingType) -> bool:
        return ftype.value in self.endpoint_exemptions.get(endpoint.lower(), set())
