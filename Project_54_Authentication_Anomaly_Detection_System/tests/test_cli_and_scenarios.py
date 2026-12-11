import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

from authguard import cli
from authguard.baseline.builder import build_baselines
from authguard.config import Allowlist, Settings
from authguard.detect.engine import Engine
from authguard.geo.geoip import GeoResolver
from authguard.ingest.pipeline import ingest_file
from authguard.schema.enums import FindingType
from authguard.storage import Store


def test_end_to_end_attack_vs_benign(tmp_path):
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        [sys.executable, str(root / "scripts" / "make_datasets.py")],
        check=True,
    )

    store = Store(tmp_path / "e2e.db")
    ingest_file(root / "data" / "samples" / "baseline.jsonl", store)
    baselines = build_baselines(store.load_events())
    for base in baselines.values():
        store.save_baseline(base)
    store.mark_baselined()

    settings = Settings.load()
    allowlist = Allowlist.load()
    resolver = GeoResolver.load()

    # Benign sample must produce zero alerts
    benign_store = Store(tmp_path / "benign.db")
    ingest_file(root / "data" / "samples" / "benign.jsonl", benign_store)
    benign_alerts = Engine(
        baselines, settings, allowlist, resolver, learning_mode=True
    ).run(benign_store.load_events())
    benign_store.close()
    assert benign_alerts == []

    # Attack sample must cover all 8 finding types
    ingest_file(root / "data" / "samples" / "attack.jsonl", store)
    attack_events = store.load_events(only_unbaselined=True)
    store.close()
    attack_alerts = Engine(
        baselines, settings, allowlist, resolver, learning_mode=True
    ).run(attack_events)

    seen_types = {f.type for a in attack_alerts for f in a.findings}
    assert seen_types == set(FindingType)
    assert len(attack_alerts) >= 5


def test_cli_workflow(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(cli, "DB", tmp_path / "cli.db")
    out_dir = tmp_path / "alerts"

    runner = CliRunner()
    res1 = runner.invoke(cli.main, ["ingest", str(root / "data" / "samples" / "baseline.jsonl")])
    assert res1.exit_code == 0

    res2 = runner.invoke(cli.main, ["baseline"])
    assert res2.exit_code == 0 and "built" in res2.output

    res3 = runner.invoke(
        cli.main,
        [
            "ingest",
            str(root / "data" / "samples" / "attack.jsonl"),
            str(root / "data" / "samples" / "benign.jsonl"),
        ],
    )
    assert res3.exit_code == 0

    res4 = runner.invoke(cli.main, ["detect", "--out", str(out_dir)])
    assert res4.exit_code == 0
    summary = json.loads(res4.output)
    assert len(summary) >= 5
    assert (out_dir / "authguard_dashboard.html").exists()
    assert (out_dir / "alerts.json").exists()
