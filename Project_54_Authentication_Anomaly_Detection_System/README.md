# AuthGuard — Authentication Anomaly Detection System (Project #54)

A Python-based SOC authentication monitoring, behavioral baselining, and anomaly detection engine. `authguard` normalizes multi-source authentication logs, learns per-user login habits with circular hour-of-day statistics, suppresses false positives through layered allowlisting and time-bucketed deduplication, scores risk across eight detectors mapped to MITRE ATT&CK, and outputs Markdown triage reports alongside a JSON summary and self-contained HTML SOC dashboard.

---

## Features & Detection Coverage

| Detector | Description | Weight | MITRE ATT&CK |
|---|---|---:|---|
| `brute_force` | Multiple failed logins from a single IP within the sliding window | 30 | `T1110.001` |
| `password_spray` | Low-and-slow failed attempts spread across many distinct accounts from one IP | 35 | `T1110.003` |
| `success_after_failures` | Successful login following repeated failures from the same source IP | 25 | `T1110`, `T1078` |
| `impossible_travel` | Geographic velocity between consecutive successful logins exceeding flight speed | 40 | `T1078`, `T1133` |
| `unusual_time` | Successful login outside the user's circular local-hour habit (gated by resultant length) | 10–30 | `T1078` |
| `new_device` | Unrecognized device fingerprint (`device_id` / `user_agent` / `src_ip` fallback) | 15 | `T1078` |
| `new_ip` | First successful login from an unseen `/24` IPv4 prefix | 10 | `T1133` |
| `unusual_country` | Successful login from a country never observed in the user's baseline | 20 | `T1133` |

### Supported Log Formats & Sources

- **Windows Security Events** (`windows_security`, Event IDs `4624` and `4625`, NTLM & Kerberos)
- **Linux SSH Logs** (`ssh_log`, structured JSON/CSV or raw `sshd` syslog lines)
- **Web / IdP Logs** (`web_idp`, JSONL, JSON arrays, and CSV)
- **Generic Authentication JSON** (`json_generic`)

---

## False-Positive Controls

1. **Circular Time Statistics**: Uses circular mean (`atan2(mean(sin), mean(cos))`) and mean resultant length $R \in [0, 1]$ so night-shift users wrapping across midnight are modeled accurately, and users with irregular schedules ($R < 0.5$) do not trigger time-based alerts.
2. **Learning-Mode Gating**: Baseline-dependent novelty detectors (`unusual_time`, `new_device`, `new_ip`, `unusual_country`) remain silent until a user reaches `min_baseline_samples`, while IP-level volumetric detectors (`brute_force`, `password_spray`) still catch attacks against unknown accounts.
3. **Layered Allowlisting**: Supports trusted CIDRs (e.g., corporate VPN egress), fully trusted service accounts (`always_trusted`), and per-user `trusted_countries` + `trusted_device_ids`.
4. **Time-Bucketed Suppression**: Collapses repeated bursts per `(entity, detector, suppression_bucket)` into a single prioritized alert while recording suppressed duplicates for analyst visibility.

---

## Quick Start

```bash
cd Project_54_Authentication_Anomaly_Detection_System
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Generate deterministic baseline, attack, and benign datasets
python scripts/make_datasets.py

# 1. Ingest clean baseline window and build per-user behavioral profiles
authguard ingest data/samples/baseline.jsonl
authguard baseline

# 2. Ingest evaluation logs (attack + benign) and run detection
authguard ingest data/samples/attack.jsonl data/samples/benign.jsonl
authguard detect
```

Generated investigation artifacts in `data/alerts/`:
- `<severity>-<id>.md` — Per-alert Markdown triage report with evidence and MITRE ATT&CK mapping
- `alerts.json` — Machine-readable alert export
- `authguard_dashboard.html` — Interactive SOC dashboard with severity filtering

---

## Configuration

- `config/default.json`: Thresholds, sliding windows, circular tolerance, risk weights, and severity bands (`medium >= 25`, `high >= 50`, `critical >= 75`). Override via `AUTHGUARD_CONFIG`.
- `data/allowlist.json`: Trusted CIDRs, trusted service accounts, and per-user trusted travel countries/devices. Override via `AUTHGUARD_ALLOWLIST`.
- `data/geo/geo_table.json`: Offline longest-prefix CIDR geolocation table with timezone offsets for local-hour calculation.

---

## Testing & Linting

```bash
pytest --cov=authguard --cov-report=term-missing
ruff check src tests
```
