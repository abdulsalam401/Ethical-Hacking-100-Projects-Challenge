import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

from procguard import cli
from procguard.baseline.builder import build_baselines
from procguard.config import Allowlist, Settings
from procguard.detect.engine import Engine
from procguard.ingest.pipeline import ingest_file
from procguard.schema.enums import FindingType
from procguard.storage import Store


def test_end_to_end_attack_vs_benign(tmp_path):
    root = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, str(root / "scripts" / "make_datasets.py")], check=True)

    base_store = Store(tmp_path / "base.db")
    ingest_file(root / "data" / "samples" / "baseline.jsonl", base_store)
    baselines = build_baselines(base_store.load_events())
    base_store.close()

    settings = Settings.load()
    allowlist = Allowlist.load()

    # Benign simulation must trigger zero alerts
    benign_store = Store(tmp_path / "benign.db")
    rep_b = ingest_file(root / "data" / "samples" / "benign.jsonl", benign_store)
    benign_alerts, _ = Engine(baselines, settings, allowlist).run(benign_store.load_events())
    benign_store.close()
    assert rep_b.accepted == 6 and benign_alerts == []

    # Attack simulation must detect all 9 behavioral finding types
    atk_store = Store(tmp_path / "attack.db")
    rep_a = ingest_file(root / "data" / "samples" / "attack.jsonl", atk_store)
    atk_alerts, atk_forest = Engine(baselines, settings, allowlist).run(atk_store.load_events())
    atk_store.close()
    assert rep_a.accepted == 14
    seen = {f.type for a in atk_alerts for f in a.findings}
    assert seen == set(FindingType)
    assert any(len(a.lineage) >= 3 for a in atk_alerts)
    assert len(atk_forest.roots) >= 3


def test_cli_workflow(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(cli, "DB", tmp_path / "cli.db")
    out_dir = tmp_path / "alerts"

    runner = CliRunner()
    assert runner.invoke(
        cli.main, ["ingest", str(root / "data" / "samples" / "baseline.jsonl")]
    ).exit_code == 0
    res_b = runner.invoke(cli.main, ["baseline"])
    assert res_b.exit_code == 0 and "built 3 host baselines" in res_b.output

    assert runner.invoke(
        cli.main,
        [
            "ingest",
            str(root / "data" / "samples" / "attack.jsonl"),
            str(root / "data" / "samples" / "benign.jsonl"),
        ],
    ).exit_code == 0

    res_t = runner.invoke(cli.main, ["tree", "--host", "ws-fin-01"])
    assert res_t.exit_code == 0 and "winword.exe" in res_t.output

    res_a = runner.invoke(cli.main, ["analyze", "--out", str(out_dir)])
    assert res_a.exit_code == 0
    summary = json.loads(res_a.output)
    assert len(summary) >= 6
    assert (out_dir / "alerts.json").exists()
    assert (out_dir / "procguard_dashboard.html").exists()
