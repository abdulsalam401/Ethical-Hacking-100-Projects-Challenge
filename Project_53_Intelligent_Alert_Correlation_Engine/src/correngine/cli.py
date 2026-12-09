"""Command line entry point."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__
from .correlation.engine import CorrelationEngine
from .ingestion.pipeline import IngestionPipeline
from .ingestion.readers import ReaderError
from .reporting.html import write_html_dashboard
from .reporting.json_report import write_json_report
from .schema.enums import SourceType


@click.group()
@click.version_option(__version__, prog_name="correngine")
def main() -> None:
    """Intelligent alert correlation engine."""


@main.command()
@click.argument(
    "paths",
    nargs=-1,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
@click.option("--out", type=click.Path(path_type=Path), default=None)
@click.option("--no-dedupe", is_flag=True, default=False)
@click.option("--strict", is_flag=True, default=False)
def ingest(paths, source, out, no_dedupe, strict) -> None:
    """Normalize and validate event files."""
    if not paths:
        raise click.UsageError("provide at least one file")

    pipeline = IngestionPipeline(dedupe=not no_dedupe, strict=strict)
    reports = []
    events = []
    try:
        for path in paths:
            report, file_events = pipeline.ingest_file(
                path,
                source_override=SourceType(source) if source else None,
            )
            reports.append(report.as_dict())
            events.extend(file_events)
    except (ReaderError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as handle:
            for event in events:
                handle.write(event.to_jsonl() + "\n")

    click.echo(json.dumps(reports, indent=2))
    if any(r["quarantined"] for r in reports):
        sys.exit(2)


@main.command()
@click.argument(
    "paths",
    nargs=-1,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@click.option("--source", type=click.Choice([s.value for s in SourceType]), default=None)
@click.option("--json-out", type=click.Path(path_type=Path), default=None)
@click.option("--html-out", type=click.Path(path_type=Path), default=None)
@click.option("--keep-duplicates", is_flag=True, default=False)
@click.option("--strict", is_flag=True, default=False)
def correlate(paths, source, json_out, html_out, keep_duplicates, strict) -> None:
    """Correlate events into ranked incidents and reports."""
    if not paths:
        raise click.UsageError("provide at least one file")

    pipeline = IngestionPipeline(dedupe=False, strict=strict)
    reports = []
    events = []
    try:
        for path in paths:
            report, file_events = pipeline.ingest_file(
                path,
                source_override=SourceType(source) if source else None,
            )
            reports.append(report.as_dict())
            events.extend(file_events)
    except (ReaderError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc

    result = CorrelationEngine(dedupe=not keep_duplicates).correlate(events)
    if json_out:
        write_json_report(result, json_out, ingestion_reports=reports)
    if html_out:
        write_html_dashboard(result, html_out, ingestion_reports=reports)

    payload = result.summary()
    payload["ingestion_reports"] = reports
    if json_out:
        payload["json_report"] = str(json_out)
    if html_out:
        payload["html_report"] = str(html_out)
    click.echo(json.dumps(payload, indent=2))

    if any(report["quarantined"] for report in reports):
        sys.exit(2)


if __name__ == "__main__":
    main()
