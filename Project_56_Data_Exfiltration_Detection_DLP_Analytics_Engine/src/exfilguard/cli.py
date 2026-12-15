from __future__ import annotations

import json
from pathlib import Path

import click

from .baseline.builder import build_baselines
from .config import Allowlist, get_settings
from .correlate.engine import correlate_alerts
from .detect.engine import Engine
from .ingest.pipeline import ingest_file
from .report import write_reports
from .schema.enums import SourceType
from .storage import Store

DB = Path("exfilguard.db")


@click.group()
def main() -> None:
    """Data exfiltration detection and DLP analytics engine."""


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
def ingest(paths: tuple[Path, ...], source: str | None) -> None:
    """Ingest endpoint file, archive, USB, proxy, cloud, and DNS logs."""
    store = Store(DB)
    try:
        for path in paths:
            report = ingest_file(path, store, source=SourceType(source) if source else None)
            click.echo(json.dumps(report.__dict__, indent=2))
    finally:
        store.close()


@main.command()
def baseline() -> None:
    """Build per-user and per-host behavioral baselines."""
    store = Store(DB)
    try:
        settings = get_settings()
        baselines = build_baselines(
            store.load_events(), window_minutes=settings.window_minutes
        )
        for base in baselines.values():
            store.save_baseline(base)
        store.mark_baselined()
        click.echo(f"built {len(baselines)} entity baselines")
    finally:
        store.close()


@main.command()
@click.option("--out", type=click.Path(path_type=Path), default=Path("data/alerts"))
@click.option("--all-events", "scan_all", is_flag=True, help="Analyze baselined events too.")
def analyze(out: Path, scan_all: bool) -> None:
    """Detect exfiltration anomalies, correlate multi-stage incidents, and write reports."""
    store = Store(DB)
    try:
        settings = get_settings()
        events = store.load_events(only_unbaselined=not scan_all)
        engine = Engine(store.load_baselines(), settings, Allowlist.load())
        alerts = engine.run(events)
        incidents = correlate_alerts(alerts, settings)
        for alert in alerts:
            store.save_alert(alert)
        for inc in incidents:
            store.save_incident(inc)
        write_reports(alerts, incidents, out, total_events=len(events))
        output = {
            "alerts": [
                {
                    "user": a.user,
                    "host": a.host,
                    "score": a.score,
                    "severity": a.severity.value,
                    "bytes": a.estimated_bytes,
                    "types": [f.type.value for f in a.findings],
                }
                for a in alerts
            ],
            "incidents": [
                {
                    "user": i.user,
                    "host": i.host,
                    "score": i.score,
                    "severity": i.severity.value,
                    "stages": [s.value for s in i.stages],
                    "bytes": i.estimated_bytes,
                }
                for i in incidents
            ],
        }
        click.echo(json.dumps(output, indent=2))
    finally:
        store.close()


if __name__ == "__main__":
    main()
