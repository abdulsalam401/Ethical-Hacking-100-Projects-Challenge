import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

from exfilguard import cli
from exfilguard.baseline.builder import build_baselines
from exfilguard.config import Allowlist, Settings
from exfilguard.correlate.engine import correlate_alerts
from exfilguard.detect.engine import Engine
from exfilguard.ingest.pipeline import ingest_file
from exfilguard.schema.enums import FindingType
from exfilguard.storage import Store


def test_end_to_end_attack_vs_benign(tmp_path):
    root = Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, str(root / "scripts" / "make_datasets.py")], check=True)

    base_store = Store(tmp_path / "base.db")
    ingest_file(root / "data" / "samples" / "baseline.jsonl", base_store)
    baselines = build_baselines(base_store.load_events())
    base_store.close()

    settings = Settings.load()
    allowlist = Allowlist.load()

    # Benign simulation (routine + authorized admin + CI context) must produce zero alerts
    benign_store = Store(tmp_path / "benign.db")
    rep_b = ingest_file(root / "data" / "samples" / "benign.jsonl", benign_store)
    benign_alerts = Engine(baselines, settings, allowlist).run(benign_store.load_events())
    benign_store.close()
    assert rep_b.accepted == 7 and benign_alerts == []

    # Attack simulation must detect all 8 behavioral categories (7 direct + multi-stage correlation)
    atk_store = Store(tmp_path / "attack.db")
    rep_a = ingest_file(root / "data" / "samples" / "attack.jsonl", atk_store)
    atk_alerts = Engine(baselines, settings, allowlist).run(atk_store.load_events())
    atk_incidents = correlate_alerts(atk_alerts, settings)
    atk_store.close()

    assert rep_a.accepted > 70
    seen_alert_types = {f.type for a in atk_alerts for f in a.findings}
    seen_inc_types = {ft for inc in atk_incidents for ft in inc.finding_types}
    assert seen_alert_types | seen_inc_types == set(FindingType)
    assert len(atk_incidents) >= 1


def test_cli_workflow(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(cli, "DB", tmp_path / "cli.db")
    out_dir = tmp_path / "alerts"

    runner = CliRunner()
    assert runner.invoke(
        cli.main, ["ingest", str(root / "data" / "samples" / "baseline.jsonl")]
    ).exit_code == 0

    res_b = runner.invoke(cli.main, ["baseline"])
    assert res_b.exit_code == 0 and "entity baselines" in res_b.output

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
    assert len(summary["alerts"]) >= 7
    assert len(summary["incidents"]) >= 1
    assert (out_dir / "alerts.json").exists()
    assert (out_dir / "exfilguard_dashboard.html").exists()
