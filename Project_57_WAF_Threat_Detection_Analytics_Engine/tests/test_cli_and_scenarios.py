import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

from wafsentinel import cli
from wafsentinel.analytics.baseline import build_baselines
from wafsentinel.config import Allowlist, Settings
from wafsentinel.correlation.timeline import build_campaigns
from wafsentinel.detection.engine import Engine
from wafsentinel.ingest.pipeline import ingest_file
from wafsentinel.schema.enums import FindingType
from wafsentinel.storage import Store


def test_end_to_end_attack_vs_benign(tmp_path):
    root = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, str(root / "scripts" / "make_datasets.py")], check=True)

    base_store = Store(tmp_path / "base.db")
    rep_base = ingest_file(root / "data" / "samples" / "baseline.jsonl", base_store)
    baselines = build_baselines(base_store.load_events())
    base_store.close()
    assert rep_base.accepted == 120

    settings = Settings.load()
    allowlist = Allowlist.load()

    # Benign-only run (normal browsing, normal API, attack-like legit traffic) -> 0 alerts
    ben_store = Store(tmp_path / "benign.db")
    rep_ben = ingest_file(root / "data" / "samples" / "benign.jsonl", ben_store)
    ben_alerts = Engine(baselines, settings, allowlist).run(ben_store.load_events())
    ben_store.close()
    assert rep_ben.accepted == 7 and ben_alerts == []

    # Attack run -> all 9 attack categories covered + multi-category campaign correlated
    atk_store = Store(tmp_path / "attack.db")
    rep_atk = ingest_file(root / "data" / "samples" / "attack.jsonl", atk_store)
    atk_alerts = Engine(baselines, settings, allowlist).run(atk_store.load_events())
    campaigns = build_campaigns(atk_alerts, settings)
    atk_store.close()

    assert rep_atk.accepted >= 35
    seen_types = {f.type for a in atk_alerts for f in a.findings}
    assert seen_types == set(FindingType)
    assert any(c.src_ip == "198.51.100.77" and len(c.categories) >= 4 for c in campaigns)


def test_cli_workflow(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(cli, "DB", tmp_path / "cli.db")
    out_dir = tmp_path / "alerts"

    runner = CliRunner()
    assert runner.invoke(
        cli.main, ["ingest", str(root / "data" / "samples" / "baseline.jsonl")]
    ).exit_code == 0

    res_b = runner.invoke(cli.main, ["baseline"])
    assert res_b.exit_code == 0 and "baselines" in res_b.output

    assert runner.invoke(
        cli.main,
        [
            "ingest",
            str(root / "data" / "samples" / "attack.jsonl"),
            str(root / "data" / "samples" / "benign.jsonl"),
        ],
    ).exit_code == 0

    res_a = runner.invoke(cli.main, ["analyze", "--out", str(out_dir)])
    assert res_a.exit_code == 0
    summary = json.loads(res_a.output)
    assert len(summary["alerts"]) >= 9
    assert len(summary["campaigns"]) >= 1
    assert (out_dir / "alerts.json").exists()
    assert (out_dir / "wafsentinel_dashboard.html").exists()
