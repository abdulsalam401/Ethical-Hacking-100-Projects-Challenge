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
    min_baseline_samples: int = 10
    chain_min_depth: int = 3
    suppression_minutes: int = 15
    office_parents: tuple[str, ...] = ()
    browser_parents: tuple[str, ...] = ()
    shell_and_script_children: tuple[str, ...] = ()
    temp_dirs: tuple[str, ...] = ()
    system_binary_paths: dict[str, tuple[str, ...]] = field(default_factory=dict)
    weights: dict[FindingType, int] = field(default_factory=dict)
    severity_bands: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        source = Path(os.getenv("PROCGUARD_CONFIG", path or DEFAULT_CONFIG))
        data = json.loads(source.read_text(encoding="utf-8"))
        weights = {FindingType(k): v for k, v in data.pop("weights", {}).items()}
        sys_paths = {
            k.lower(): tuple(p.lower() for p in v)
            for k, v in data.pop("system_binary_paths", {}).items()
        }
        return cls(
            min_baseline_samples=data.get("min_baseline_samples", 10),
            chain_min_depth=data.get("chain_min_depth", 3),
            suppression_minutes=data.get("suppression_minutes", 15),
            office_parents=tuple(x.lower() for x in data.get("office_parents", ())),
            browser_parents=tuple(x.lower() for x in data.get("browser_parents", ())),
            shell_and_script_children=tuple(
                x.lower() for x in data.get("shell_and_script_children", ())
            ),
            temp_dirs=tuple(x.lower() for x in data.get("temp_dirs", ())),
            system_binary_paths=sys_paths,
            weights=weights,
            severity_bands=data.get("severity_bands", {}),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.load()


class Allowlist:
    def __init__(self, payload: dict) -> None:
        self.trusted_executables = {p.lower() for p in payload.get("trusted_executables", [])}
        self.trusted_parent_child: dict[str, set[str]] = {
            k.lower(): {c.lower() for c in v}
            for k, v in payload.get("trusted_parent_child", {}).items()
        }
        self.trusted_cmdline_patterns = tuple(
            p.lower() for p in payload.get("trusted_cmdline_patterns", [])
        )
        self.trusted_users = {u.lower() for u in payload.get("trusted_users", [])}

    @classmethod
    def load(cls, path: Path | None = None) -> Allowlist:
        source = Path(os.getenv("PROCGUARD_ALLOWLIST", path or DEFAULT_ALLOWLIST))
        return cls(json.loads(source.read_text(encoding="utf-8")) if source.exists() else {})

    def user_trusted(self, user: str) -> bool:
        return user.lower() in self.trusted_users

    def executable_trusted(self, exe_path: str) -> bool:
        return exe_path.lower() in self.trusted_executables

    def edge_trusted(self, parent_name: str, exe_name: str) -> bool:
        return exe_name.lower() in self.trusted_parent_child.get(parent_name.lower(), set())

    def cmdline_trusted(self, cmdline: str) -> bool:
        low = cmdline.lower()
        return any(pat in low for pat in self.trusted_cmdline_patterns)
