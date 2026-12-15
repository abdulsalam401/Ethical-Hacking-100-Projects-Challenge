from __future__ import annotations

import json
import logging
from pathlib import Path

import click

from .analytics.baseline import build_baselines
from .config import Allowlist, get_settings
from .correlation.timeline import build_campaigns
from .detection.engine import Engine
from .ingest.pipeline import ingest_file
from .reporting.reports import write_reports
from .schema.enums import SourceType
from .storage import Store

DB = Path("wafsentinel.db")


@click.group()
@click.option("--verbose", is_flag=True, help="Enable debug logging.")
def main(verbose: bool) -> None:
    """WAFSentinel web application firewall analytics engine."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
def ingest(paths: tuple[Path, ...], source: str | None) -> None:
    """Ingest ModSecurity, AWS WAF, Cloudflare WAF, or reverse-proxy logs."""
    store = Store(DB)
    try:
        for path in paths:
            report = ingest_file(path, store, source=SourceType(source) if source else None)
            click.echo(json.dumps(report.__dict__, indent=2))
    finally:
        store.close()


@main.command()
def baseline() -> None:
    """Build per-application and per-IP HTTP baselines."""
    store = Store(DB)
    try:
        settings = get_settings()
        baselines = build_baselines(
            store.load_events(), window_minutes=settings.window_minutes
        )
        for base in baselines.values():
            store.save_baseline(base)
        store.mark_baselined()
        click.echo(f"built {len(baselines)} baselines")
    finally:
        store.close()


@main.command()
@click.option("--out", type=click.Path(path_type=Path), default=Path("data/alerts"))
@click.option("--all-events", "scan_all", is_flag=True, help="Analyze baselined events too.")
def analyze(out: Path, scan_all: bool) -> None:
    """Detect WAF attacks, correlate timelines, and write SOC reports."""
    store = Store(DB)
    try:
        settings = get_settings()
        events = store.load_events(only_unbaselined=not scan_all)
        engine = Engine(store.load_baselines(), settings, Allowlist.load())
        alerts = engine.run(events)
        campaigns = build_campaigns(alerts, settings)
        for a in alerts:
            store.save_alert(a)
        for c in campaigns:
            store.save_campaign(c)
        write_reports(alerts, campaigns, out, total_requests=len(events))
        output = {
            "alerts": [
                {
                    "src_ip": a.src_ip,
                    "host": a.host,
                    "method": a.method,
                    "endpoint": a.endpoint,
                    "waf_action": a.waf_action.value,
                    "score": a.score,
                    "severity": a.severity.value,
                    "types": [f.type.value for f in a.findings],
                }
                for a in alerts
            ],
            "campaigns": [
                {
                    "src_ip": c.src_ip,
                    "score": c.score,
                    "severity": c.severity.value,
                    "categories": [x.value for x in c.categories],
                    "blocked": c.blocked_count,
                    "allowed": c.allowed_count,
                }
                for c in campaigns
            ],
        }
        click.echo(json.dumps(output, indent=2))
    finally:
        store.close()


if __name__ == "__main__":
    main()
