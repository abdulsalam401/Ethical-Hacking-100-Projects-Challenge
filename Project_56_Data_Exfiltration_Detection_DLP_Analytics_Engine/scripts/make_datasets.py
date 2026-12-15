"""Deterministic synthetic DLP and exfiltration telemetry generator (seed 56)."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(56)
OUT = Path(__file__).resolve().parents[1] / "data" / "samples"
OUT.mkdir(parents=True, exist_ok=True)


def rec(source: str, **fields) -> str:
    return json.dumps({"source": source, "record": fields})


def baseline_lines() -> list[str]:
    start = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    users = [
        ("alice", "ws-exec-01", "C:\\Users\\alice\\Documents\\"),
        ("bob", "ws-fin-02", "C:\\Users\\bob\\Finance\\"),
        ("carol", "ws-hr-01", "C:\\Users\\carol\\HR\\"),
        ("dave", "ws-eng-01", "/home/dave/src/"),
        ("eve", "ws-mkt-01", "C:\\Users\\eve\\Campaigns\\"),
        ("frank", "ws-legal-01", "C:\\Users\\frank\\Contracts\\"),
        ("grace", "ws-rnd-01", "/home/grace/designs/"),
        ("admin.ops", "srv-ops-01", "/var/backups/"),
    ]
    lines: list[str] = []
    for day in range(7):
        d = start + timedelta(days=day)
        for user, host, base_dir in users:
            for idx in range(3):
                t = d + timedelta(hours=idx * 2, minutes=random.randint(0, 45))
                lines.append(
                    rec(
                        "file_event",
                        timestamp=t.isoformat(),
                        user=user,
                        host=host,
                        action="access",
                        file_path=f"{base_dir}report_{day}_{idx}.docx",
                        file_size=random.randint(40_000, 350_000),
                        file_count=random.randint(1, 3),
                        sensitivity="internal",
                    )
                )
                lines.append(
                    rec(
                        "proxy_upload",
                        timestamp=(t + timedelta(minutes=2)).isoformat(),
                        user=user,
                        host=host,
                        dest_domain="sharepoint.corp.example",
                        url="https://sharepoint.corp.example/sites/team/upload",
                        http_method="POST",
                        bytes_out=random.randint(120_000, 650_000),
                        file_name=f"report_{day}_{idx}.docx",
                        sensitivity="internal",
                    )
                )
    return lines


def attack_lines() -> list[str]:
    t0 = datetime(2026, 12, 14, 15, 0, tzinfo=timezone.utc)
    lines: list[str] = []

    # Scenario 2: Bulk collection (bob accesses 32 confidential finance files)
    for i in range(32):
        lines.append(
            rec(
                "file_event",
                timestamp=(t0 + timedelta(seconds=i * 5)).isoformat(),
                user="bob",
                host="ws-fin-02",
                action="access",
                file_path=f"C:\\Share\\Finance\\Ledger_2026_{i:02d}.xlsx",
                file_size=450_000,
                sensitivity="confidential",
                content_tags=["financial"],
            )
        )

    # Scenario 3: Data staging (carol copies 6 payroll files to Temp staging dir)
    for i in range(6):
        lines.append(
            rec(
                "file_event",
                timestamp=(t0 + timedelta(minutes=10, seconds=i * 8)).isoformat(),
                user="carol",
                host="ws-hr-01",
                action="copy",
                file_path=f"C:\\HR\\Payroll\\payroll_q4_{i}.csv",
                dest_path=f"C:\\Users\\carol\\Temp\\stage\\payroll_q4_{i}.csv",
                file_size=620_000,
                sensitivity="confidential",
                content_tags=["pii", "payroll"],
            )
        )

    # Scenario 4: Archive preparation (dave creates large 18 MB 7z archive in /tmp)
    lines.append(
        rec(
            "archive_event",
            timestamp=(t0 + timedelta(minutes=20)).isoformat(),
            user="dave",
            host="ws-eng-01",
            action="archive",
            archive_path="/tmp/core_repo_bundle.7z",
            archive_size=18_874_368,
            file_count=14,
            compression_tool="7z",
            sensitivity="confidential",
            content_tags=["source_code"],
        )
    )

    # Scenario 5: Unusual outbound upload (eve uploads 28 MB to unapproved proxy destination)
    lines.append(
        rec(
            "proxy_upload",
            timestamp=(t0 + timedelta(minutes=25)).isoformat(),
            user="eve",
            host="ws-mkt-01",
            dest_domain="drop-relay.unapproved.example",
            url="https://drop-relay.unapproved.example/api/v1/push",
            http_method="POST",
            bytes_out=29_360_128,
            file_name="customer_leads_export.csv",
            sensitivity="internal",
        )
    )

    # Scenario 6: Cloud storage misuse + sensitive movement (frank -> mega.nz)
    lines.append(
        rec(
            "cloud_upload",
            timestamp=(t0 + timedelta(minutes=30)).isoformat(),
            user="frank",
            host="ws-legal-01",
            provider="mega",
            dest_domain="mega.nz",
            bucket_or_share="personal-drop",
            file_path="C:\\Users\\frank\\Contracts\\merger_term_sheet.pdf",
            bytes_out=12_582_912,
            sensitivity="confidential",
            content_tags=["pii"],
            approved_tenant=False,
        )
    )

    # Scenario 7: Removable media copying (grace -> USB stick)
    for i in range(4):
        lines.append(
            rec(
                "usb_event",
                timestamp=(t0 + timedelta(minutes=35, seconds=i * 12)).isoformat(),
                user="grace",
                host="ws-rnd-01",
                action="copy",
                device_id="USB-SANDISK-991",
                volume_label="SANDISK_64G",
                file_path=f"/home/grace/designs/asic_blueprint_{i}.cad",
                dest_path=f"/media/grace/SANDISK_64G/asic_blueprint_{i}.cad",
                file_size=1_800_000,
                sensitivity="restricted",
                content_tags=["source_code"],
            )
        )

    # Scenario 8: Complete multi-stage exfiltration (alice: collect -> stage -> archive -> exfil)
    t_ex = t0 + timedelta(minutes=45)
    for i in range(30):
        lines.append(
            rec(
                "file_event",
                timestamp=(t_ex + timedelta(seconds=i * 2)).isoformat(),
                user="alice",
                host="ws-exec-01",
                action="access",
                file_path=f"C:\\Finance\\Board\\q4_board_{i:02d}.xlsx",
                file_size=800_000,
                sensitivity="confidential",
                content_tags=["financial"],
            )
        )
    for i in range(6):
        lines.append(
            rec(
                "file_event",
                timestamp=(t_ex + timedelta(minutes=3, seconds=i * 4)).isoformat(),
                user="alice",
                host="ws-exec-01",
                action="copy",
                file_path=f"C:\\Finance\\Board\\q4_board_{i:02d}.xlsx",
                dest_path=f"C:\\Users\\alice\\Temp\\q4_export\\q4_board_{i:02d}.xlsx",
                file_size=950_000,
                sensitivity="confidential",
                content_tags=["financial"],
            )
        )
    lines.append(
        rec(
            "archive_event",
            timestamp=(t_ex + timedelta(minutes=6)).isoformat(),
            user="alice",
            host="ws-exec-01",
            action="archive",
            archive_path="C:\\Users\\alice\\Temp\\q4_export\\q4_pack.zip",
            archive_size=25_165_824,
            file_count=6,
            compression_tool="zip",
            sensitivity="confidential",
            content_tags=["financial"],
        )
    )
    lines.append(
        rec(
            "cloud_upload",
            timestamp=(t_ex + timedelta(minutes=9)).isoformat(),
            user="alice",
            host="ws-exec-01",
            provider="anonfiles",
            dest_domain="anonfiles.com",
            url="https://anonfiles.com/upload",
            file_path="C:\\Users\\alice\\Temp\\q4_export\\q4_pack.zip",
            bytes_out=25_165_824,
            sensitivity="confidential",
            content_tags=["financial"],
            approved_tenant=False,
        )
    )
    lines.append(
        rec(
            "dns_query",
            timestamp=(t_ex + timedelta(minutes=10)).isoformat(),
            user="alice",
            host="ws-exec-01",
            query_domain="a9f4k2m8x7q3z1p5r8v2n6c4b9t0w3y7.tunnel.bad.example",
            query_type="TXT",
            bytes_out=128,
        )
    )
    return lines


def benign_lines() -> list[str]:
    t0 = datetime(2026, 12, 14, 11, 0, tzinfo=timezone.utc)
    lines: list[str] = []

    # Scenario 1: Normal employee routine file access and approved upload
    for i in range(3):
        lines.append(
            rec(
                "file_event",
                timestamp=(t0 + timedelta(minutes=i)).isoformat(),
                user="dave",
                host="ws-eng-01",
                action="access",
                file_path=f"/home/dave/src/readme_{i}.md",
                file_size=25_000,
                sensitivity="internal",
            )
        )
    lines.append(
        rec(
            "cloud_upload",
            timestamp=(t0 + timedelta(minutes=5)).isoformat(),
            user="dave",
            host="ws-eng-01",
            provider="onedrive_corp",
            dest_domain="onedrive-corp.example",
            file_path="/home/dave/src/sprint_notes.pdf",
            bytes_out=450_000,
            sensitivity="internal",
            approved_tenant=True,
        )
    )

    # Scenario 9: Authorized administrator performing legitimate bulk DR transfer (180 MB)
    lines.append(
        rec(
            "cloud_upload",
            timestamp=(t0 + timedelta(minutes=15)).isoformat(),
            user="admin.ops",
            host="srv-ops-01",
            provider="corp_s3",
            dest_domain="s3-corp-dr.example.com",
            bucket_or_share="s3://corp-dr-vault/nightly-20261214.tar.gz",
            file_path="/var/backups/nightly-20261214.tar.gz",
            bytes_out=188_743_680,
            sensitivity="confidential",
            content_tags=["financial"],
            approved_tenant=True,
        )
    )

    # Scenario 10: Contextually benign bulk CI workspace access & public build archive
    lines.append(
        rec(
            "file_event",
            timestamp=(t0 + timedelta(minutes=25)).isoformat(),
            user="ci.runner",
            host="ci-build-01",
            action="access",
            file_path="/opt/ci/builds/app-v2/src/module.py",
            file_size=4096,
            file_count=40,
            sensitivity="public",
        )
    )
    lines.append(
        rec(
            "archive_event",
            timestamp=(t0 + timedelta(minutes=27)).isoformat(),
            user="ci.runner",
            host="ci-build-01",
            action="archive",
            archive_path="/opt/ci/builds/app-v2/dist_pkg.tar.gz",
            archive_size=12_582_912,
            file_count=40,
            compression_tool="tar",
            sensitivity="public",
        )
    )
    return lines


if __name__ == "__main__":
    for name, fn in (
        ("baseline.jsonl", baseline_lines),
        ("attack.jsonl", attack_lines),
        ("benign.jsonl", benign_lines),
    ):
        rows = fn()
        (OUT / name).write_text("\n".join(rows) + "\n", encoding="utf-8")
        print(f"{name}: {len(rows)} events")
