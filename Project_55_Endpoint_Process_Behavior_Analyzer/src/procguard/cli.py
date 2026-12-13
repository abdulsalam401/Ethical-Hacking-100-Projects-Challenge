from __future__ import annotations

import json
from pathlib import Path

import click

from .baseline.builder import build_baselines
from .config import Allowlist, get_settings
from .detect.engine import Engine
from .ingest.pipeline import ingest_file
from .report import write_reports
from .schema.enums import SourceType
from .storage import Store
from .tree.builder import build_process_forest

DB = Path("procguard.db")


@click.group()
def main() -> None:
    """Endpoint process behavior analyzer."""


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
def ingest(paths: tuple[Path, ...], source: str | None) -> None:
    """Ingest Sysmon, auditd, or generic process telemetry into the store."""
    store = Store(DB)
    try:
        for path in paths:
            report = ingest_file(path, store, source=SourceType(source) if source else None)
            click.echo(json.dumps(report.__dict__, indent=2))
    finally:
        store.close()


@main.command()
def baseline() -> None:
    """Build per-host behavioral baselines from ingested events."""
    store = Store(DB)
    try:
        baselines = build_baselines(store.load_events())
        for base in baselines.values():
            store.save_baseline(base)
        store.mark_baselined()
        click.echo(f"built {len(baselines)} host baselines")
    finally:
        store.close()


@main.command()
@click.option("--out", type=click.Path(path_type=Path), default=Path("data/alerts"))
@click.option("--all-events", "scan_all", is_flag=True, help="Analyze baselined events as well.")
def analyze(out: Path, scan_all: bool) -> None:
    """Reconstruct process trees, detect anomalies, and write reports."""
    store = Store(DB)
    try:
        events = store.load_events(only_unbaselined=not scan_all)
        engine = Engine(store.load_baselines(), get_settings(), Allowlist.load())
        alerts, forest = engine.run(events)
        for alert in alerts:
            store.save_alert(alert)
        write_reports(
            alerts,
            out,
            total_events=len(events),
            total_trees=len(forest.roots),
        )
        summary = [
            {
                "host": a.host,
                "user": a.user,
                "exe": a.exe_name,
                "pid": a.pid,
                "score": a.score,
                "severity": a.severity.value,
                "lineage": a.lineage,
                "types": [f.type.value for f in a.findings],
            }
            for a in alerts
        ]
        click.echo(json.dumps(summary, indent=2))
    finally:
        store.close()


@main.command()
@click.option("--host", default=None, help="Filter reconstructed trees by hostname.")
@click.option("--all-events", "scan_all", is_flag=True, help="Include baselined events.")
def tree(host: str | None, scan_all: bool) -> None:
    """Print reconstructed process trees."""
    store = Store(DB)
    try:
        events = store.load_events(only_unbaselined=not scan_all)
        if host:
            events = [e for e in events if e.host == host.lower()]
        forest = build_process_forest(events)
        for root in forest.roots:
            click.echo(f"=== Host: {root.event.host} ===")
            click.echo(forest.render_ascii(root))
            click.echo("")
    finally:
        store.close()


if __name__ == "__main__":
    main()
