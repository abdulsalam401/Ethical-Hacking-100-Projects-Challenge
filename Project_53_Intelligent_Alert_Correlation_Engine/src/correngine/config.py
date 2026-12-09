"""Runtime settings and asset inventory."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, Field

from .schema.enums import AssetCriticality

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"


class Settings(BaseModel):
    quarantine_dir: Path = DATA_DIR / "quarantine"
    asset_inventory_path: Path = DATA_DIR / "asset_inventory.json"
    max_record_bytes: int = Field(default=1_048_576, gt=0)
    strict: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        quarantine_dir=Path(os.getenv("CORRENGINE_QUARANTINE", DATA_DIR / "quarantine")),
        asset_inventory_path=Path(
            os.getenv("CORRENGINE_INVENTORY", DATA_DIR / "asset_inventory.json")
        ),
        strict=os.getenv("CORRENGINE_STRICT", "").lower() in {"1", "true", "yes"},
    )


@lru_cache(maxsize=1)
def get_asset_inventory() -> dict[str, AssetCriticality]:
    path = get_settings().asset_inventory_path
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {str(host).lower(): AssetCriticality(level) for host, level in raw.items()}


def criticality_for(host: str | None) -> AssetCriticality:
    if not host:
        return AssetCriticality.MEDIUM
    return get_asset_inventory().get(host.lower(), AssetCriticality.MEDIUM)
