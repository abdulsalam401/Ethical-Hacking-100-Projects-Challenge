from __future__ import annotations

import json
from pathlib import Path

import click

from .baseline.builder import build_baselines
from .config import Allowlist, get_settings
from .detect.engine import Engine
from .geo.geoip import get_resolver
from .ingest.pipeline import ingest_file
from .report import write_reports
from .schema.enums import SourceType
from .storage import Store

DB = Path("authguard.db")


@click.group()
def main() -> None:
    """Authentication anomaly detection."""


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
def ingest(paths: tuple[Path, ...], source: str | None) -> None:
    """Ingest authentication logs into the store."""
    store = Store(DB)
    try:
        for path in paths:
            report = ingest_file(path, store, source=SourceType(source) if source else None)
            click.echo(json.dumps(report.__dict__, indent=2))
    finally:
        store.close()


@main.command()
def baseline() -> None:
    """Build user baselines from everything ingested so far."""
    store = Store(DB)
    try:
        baselines = build_baselines(store.load_events())
        for base in baselines.values():
            store.save_baseline(base)
        store.mark_baselined()
        click.echo(f"built {len(baselines)} baselines")
    finally:
        store.close()


@main.command()
@click.option("--out", type=click.Path(path_type=Path), default=Path("data/alerts"))
@click.option("--no-learning-mode", is_flag=True)
@click.option("--all-events", "scan_all", is_flag=True, help="Score baselined events as well.")
def detect(out: Path, no_learning_mode: bool, scan_all: bool) -> None:
    """Score events and write investigation reports."""
    store = Store(DB)
    try:
        settings = get_settings()
        engine = Engine(
            store.load_baselines(),
            settings,
            Allowlist.load(),
            get_resolver(),
            learning_mode=not no_learning_mode,
        )
        events = store.load_events(only_unbaselined=not scan_all)
        alerts = engine.run(events)
        for alert in alerts:
            store.save_alert(alert)
        write_reports(alerts, out)
        summary = [
            {
                "user": a.user,
                "score": a.score,
                "severity": a.severity.value,
                "types": [f.type.value for f in a.findings],
            }
            for a in alerts
        ]
        click.echo(json.dumps(summary, indent=2))
    finally:
        store.close()


if __name__ == "__main__":
    main()
