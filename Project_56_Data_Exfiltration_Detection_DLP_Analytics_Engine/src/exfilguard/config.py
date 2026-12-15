from __future__ import annotations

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
    window_minutes: int = 30
    correlation_window_minutes: int = 90
    min_baseline_samples: int = 15
    bulk_collection_min_files: int = 25
    bulk_collection_baseline_multiplier: float = 3.0
    staging_min_files: int = 5
    archive_min_bytes: int = 5_242_880
    archive_min_files: int = 5
    outbound_min_bytes: int = 10_485_760
    outbound_baseline_multiplier: float = 4.0
    usb_min_files: int = 3
    usb_min_bytes: int = 2_097_152
    dns_min_entropy: float = 3.8
    dns_min_subdomain_len: int = 30
    suppression_minutes: int = 30
    staging_dir_patterns: tuple[str, ...] = ()
    cloud_storage_domains: tuple[str, ...] = ()
    approved_cloud_domains: tuple[str, ...] = ()
    sensitive_labels: tuple[str, ...] = ()
    sensitive_tags: tuple[str, ...] = ()
    weights: dict[FindingType, int] = field(default_factory=dict)
    severity_bands: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        source = Path(os.getenv("EXFILGUARD_CONFIG", path or DEFAULT_CONFIG))
        data = json.loads(source.read_text(encoding="utf-8"))
        weights = {FindingType(k): v for k, v in data.pop("weights", {}).items()}
        return cls(
            window_minutes=data.get("window_minutes", 30),
            correlation_window_minutes=data.get("correlation_window_minutes", 90),
            min_baseline_samples=data.get("min_baseline_samples", 15),
            bulk_collection_min_files=data.get("bulk_collection_min_files", 25),
            bulk_collection_baseline_multiplier=data.get(
                "bulk_collection_baseline_multiplier", 3.0
            ),
            staging_min_files=data.get("staging_min_files", 5),
            archive_min_bytes=data.get("archive_min_bytes", 5_242_880),
            archive_min_files=data.get("archive_min_files", 5),
            outbound_min_bytes=data.get("outbound_min_bytes", 10_485_760),
            outbound_baseline_multiplier=data.get("outbound_baseline_multiplier", 4.0),
            usb_min_files=data.get("usb_min_files", 3),
            usb_min_bytes=data.get("usb_min_bytes", 2_097_152),
            dns_min_entropy=data.get("dns_min_entropy", 3.8),
            dns_min_subdomain_len=data.get("dns_min_subdomain_len", 30),
            suppression_minutes=data.get("suppression_minutes", 30),
            staging_dir_patterns=tuple(x.lower() for x in data.get("staging_dir_patterns", ())),
            cloud_storage_domains=tuple(x.lower() for x in data.get("cloud_storage_domains", ())),
            approved_cloud_domains=tuple(
                x.lower() for x in data.get("approved_cloud_domains", ())
            ),
            sensitive_labels=tuple(x.lower() for x in data.get("sensitive_labels", ())),
            sensitive_tags=tuple(x.lower() for x in data.get("sensitive_tags", ())),
            weights=weights,
            severity_bands=data.get("severity_bands", {}),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.load()


class Allowlist:
    def __init__(self, payload: dict) -> None:
        self.authorized_bulk_users: dict[str, dict] = {
            k.lower(): v for k, v in payload.get("authorized_bulk_users", {}).items()
        }
        self.approved_destinations: set[str] = {
            d.lower() for d in payload.get("approved_destinations", [])
        }
        self.approved_workspaces: tuple[str, ...] = tuple(
            w.lower() for w in payload.get("approved_workspaces", [])
        )

    @classmethod
    def load(cls, path: Path | None = None) -> Allowlist:
        source = Path(os.getenv("EXFILGUARD_ALLOWLIST", path or DEFAULT_ALLOWLIST))
        return cls(json.loads(source.read_text(encoding="utf-8")) if source.exists() else {})

    def user_always_trusted(self, user: str) -> bool:
        return bool(self.authorized_bulk_users.get(user.lower(), {}).get("always_trusted"))

    def destination_approved(self, domain: str | None, user: str | None = None) -> bool:
        if not domain:
            return False
        dom = domain.lower()
        if any(dom == d or dom.endswith(f".{d}") for d in self.approved_destinations):
            return True
        if user:
            user_dests = self.authorized_bulk_users.get(user.lower(), {}).get(
                "approved_destinations", []
            )
            return any(dom == d.lower() or dom.endswith(f".{d.lower()}") for d in user_dests)
        return False

    def bulk_transfer_authorized(self, user: str, domain: str | None, bytes_out: int) -> bool:
        cfg = self.authorized_bulk_users.get(user.lower())
        if not cfg:
            return False
        if cfg.get("always_trusted"):
            return True
        max_b = cfg.get("max_approved_bytes", 0)
        return self.destination_approved(domain, user) and (max_b == 0 or bytes_out <= max_b)

    def workspace_approved(self, path: str | None) -> bool:
        if not path:
            return False
        low = path.lower()
        return any(low.startswith(ws) or ws in low for ws in self.approved_workspaces)
