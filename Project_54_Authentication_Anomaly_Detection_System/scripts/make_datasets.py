"""Deterministic dataset generator (seed 53)."""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(53)
OUT = Path(__file__).resolve().parents[1] / "data" / "samples"
OUT.mkdir(parents=True, exist_ok=True)

USERS = {
    "j.rivera": ("81.2.69.10", "Mozilla/5.0 (Windows NT 10.0) Chrome/131", 9, 18),
    "m.okafor": ("82.14.100.20", "Mozilla/5.0 (Macintosh) Safari/17", 8, 17),
    "d.almeida": ("188.84.12.33", "Mozilla/5.0 (X11; Linux) Firefox/133", 10, 19),
    "s.novak": ("89.102.44.7", "Mozilla/5.0 (Windows NT 10.0) Edge/131", 7, 16),
    "n.haq": ("82.14.100.55", "Mozilla/5.0 (Windows NT 10.0) Chrome/131", 22, 6),
    "t.bauer": ("84.118.30.9", "Mozilla/5.0 (iPhone) Safari/17", 8, 18),
    "svc_backup": ("10.20.4.5", "curl/8.5", 1, 23),
}


def env(user, ip, ts, result="success", ua=None, source="web_idp", device=None, **extra):
    return json.dumps(
        {
            "source": source,
            "record": {
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                "user": user,
                "src_ip": ip,
                "success": result == "success",
                "result": result,
                "user_agent": ua or USERS.get(user, ("", "", 0, 0))[1],
                "device_id": device,
                **extra,
            },
        }
    )


def baseline_lines():
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    lines = []
    for day in range(30):
        date = start + timedelta(days=day)
        if date.weekday() >= 5:
            continue
        for user, (ip, _ua, begin, end) in USERS.items():
            if user == "svc_backup":
                for hour in (2, 3):
                    ts = date.replace(hour=hour, minute=random.randint(0, 50))
                    lines.append(env(user, ip, ts, source="ssh_log", status="success", method="publickey"))
                continue
            for _ in range(random.randint(2, 4)):
                if begin < end:
                    hour = random.randint(begin, end - 1)
                else:
                    span = (24 - begin) + end
                    hour = (begin + random.randint(0, span - 1)) % 24
                ts = date.replace(hour=hour, minute=random.randint(0, 59))
                lines.append(env(user, ip, ts, device=f"dev-{user}-01"))
            if random.random() < 0.2:
                lines.append(
                    env(
                        user,
                        ip,
                        date.replace(hour=begin, minute=5),
                        result="failure",
                        device=f"dev-{user}-01",
                    )
                )
    return lines


def attack_lines():
    d = datetime(2026, 12, 8, tzinfo=timezone.utc)
    lines = []
    # 1 brute force then success
    for i in range(7):
        lines.append(
            env(
                "j.rivera",
                "203.0.113.44",
                d.replace(hour=3, minute=14, second=i * 8),
                result="failure",
                ua="python-requests/2.32",
            )
        )
    lines.append(
        env(
            "j.rivera",
            "203.0.113.44",
            d.replace(hour=3, minute=15),
            ua="python-requests/2.32",
            device="dev-attacker",
        )
    )
    # 2 password spray
    targets = list(USERS)[:7] + ["admin", "helpdesk"]
    for i, user in enumerate(targets):
        lines.append(
            env(
                user,
                "198.51.100.23",
                d.replace(hour=9, minute=2, second=i * 3),
                result="failure",
                ua="Mozilla/5.0 (Windows NT 10.0) Chrome/131",
            )
        )
    # 3 impossible travel: Manchester -> Tokyo 40 min later
    lines.append(
        env(
            "m.okafor",
            "82.14.100.20",
            d.replace(hour=9, minute=0),
            device="dev-m.okafor-01",
        )
    )
    lines.append(
        env(
            "m.okafor",
            "133.242.11.8",
            d.replace(hour=9, minute=40),
            ua="Mozilla/5.0 (Macintosh) Safari/17",
            device="dev-m.okafor-01",
        )
    )
    # 4 unusual time for a 9-5 user
    lines.append(
        env(
            "s.novak",
            "89.102.44.7",
            d.replace(hour=3, minute=12),
            device="dev-s.novak-01",
        )
    )
    # 5 new device from new network
    lines.append(
        env(
            "d.almeida",
            "91.219.236.14",
            d.replace(hour=11, minute=30),
            ua="Mozilla/5.0 (Android 14) Chrome/131",
            device="dev-unknown-android",
        )
    )
    return lines


def benign_lines():
    d = datetime(2026, 12, 8, tzinfo=timezone.utc)
    lines = []
    # normal logins, usual hours, known devices
    for user, (ip, _ua, begin, _end) in USERS.items():
        if user == "svc_backup":
            continue
        lines.append(
            env(
                user,
                ip,
                d.replace(hour=(begin + 1) % 24, minute=10),
                device=f"dev-{user}-01",
            )
        )
    # VPN egress in trusted CIDR -> new IP but no alert
    lines.append(
        env(
            "j.rivera",
            "10.8.0.9",
            d.replace(hour=10, minute=5),
            device="dev-j.rivera-01",
        )
    )
    # allowlisted traveler in JP
    lines.append(
        env(
            "t.bauer",
            "133.242.99.4",
            d.replace(hour=9, minute=20),
            ua="Mozilla/5.0 (iPhone) Safari/17",
            device="dev-tb-01",
        )
    )
    # a single occasional failure
    lines.append(
        env(
            "m.okafor",
            "82.14.100.20",
            d.replace(hour=14, minute=2),
            result="failure",
            device="dev-m.okafor-01",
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
