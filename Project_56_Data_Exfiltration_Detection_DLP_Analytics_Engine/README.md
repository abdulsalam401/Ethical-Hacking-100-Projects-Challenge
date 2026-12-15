# ExfilGuard — Data Exfiltration Detection & DLP Analytics Engine (Project #56)

A Python-based defensive DLP and exfiltration analytics platform that correlates endpoint file activity, archive creation, removable media transfers, HTTP/HTTPS proxy uploads, cloud storage uploads, and DNS metadata to detect intentional data theft and reconstruct multi-stage exfiltration incidents.

---

## Architecture Overview

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full design breakdown.

```
JSON / JSONL Telemetry (file, archive, usb, proxy, cloud, dns)
   │
   ▼  ingest/normalizers.py + ingest/pipeline.py (Pydantic v2 + SHA-256 dedup)
   ▼  storage.py (SQLite: events, baselines, alerts, incidents)
   ├──▶ baseline/builder.py + baseline/stats.py (user/host upload & access profiles)
   └──▶ detect/engine.py + detect/detectors.py (7 behavioral & DLP detectors)
           │
           ▼  correlate/engine.py (collection -> staging -> archive -> transfer)
           ▼  scoring.py + mapping/mitre.py + report.py (JSON, Markdown, HTML)
```

---

## Detection Logic & False-Positive Controls

| Category | Detection Logic & Thresholds | Weight | MITRE ATT&CK |
|---|---|---:|---|
| `bulk_collection` | Sliding-window file access count `>= 25` or `>= 3.0x` user baseline mean | 25 | `T1005`, `T1119` |
| `data_staging` | `>= 5` files copied/staged into temporary/staging directories | 25 | `T1074.001` |
| `archive_preparation` | Archive `>= 5 MB` or `>= 5` files (or sensitive archive in staging dir) | 25 | `T1560.001` |
| `unusual_outbound_transfer` | Proxy/cloud egress `>= 10 MB` or `>= 4.0x` baseline mean; high-entropy DNS (`>= 3.8`) | 30 | `T1041`, `T1048` |
| `sensitive_data_movement` | External/USB movement of `confidential`/`restricted` or tagged (`pii`, `financial`, `source_code`) files | 35 | `T1005`, `T1048` |
| `cloud_storage_misuse` | Uploads to unapproved external cloud storage providers (`approved_tenant != true`) | 30 | `T1567.002` |
| `removable_media_copy` | Sensitive or bulk (`>= 3` files / `>= 2 MB`) copying to USB removable media | 30 | `T1052.001` |
| `multi_stage_exfiltration` | Correlated `collection -> staging -> archive -> transfer` incident sequence within 90 min | 45 | `T1074.001`, `T1560.001`, `T1041` |

False-positive controls in [`config/default.json`](./config/default.json) and [`data/allowlist.json`](./data/allowlist.json):
- **Authorized Bulk Workflows**: Exempts approved administrators (`admin.ops`, `svc_backup`) transferring to approved destinations (`s3-corp-dr.example.com`) within approved byte budgets.
- **Contextual Workspace Filtering**: Approved CI/build directories (`/opt/ci/builds/`, `C:\builds\`) accessing or archiving `public` artifacts do not alert.
- **Approved Cloud Tenants**: Uploads to corporate cloud tenants (`approved_tenant=true` + approved corporate domains) for routine `internal`/`public` files remain silent.

---

## Sample Datasets

Generated deterministically via `python scripts/make_datasets.py`:
- `data/samples/baseline.jsonl` (**336 events**): 7 days of normal employee file access and routine SharePoint uploads across 8 users/hosts.
- `data/samples/attack.jsonl` (**84 events**): Covers bulk collection (`bob`), staging (`carol`), archive prep (`dave`), unusual proxy upload (`eve`), cloud misuse + PII (`frank`), USB copy (`grace`), and a full 4-stage exfiltration + DNS tunnel (`alice`).
- `data/samples/benign.jsonl` (**7 events**): Covers routine file access and approved OneDrive upload (`dave`), an authorized 180 MB confidential DR backup (`admin.ops -> s3-corp-dr.example.com`), and contextually benign CI bulk access/archiving of 40 public files (`/opt/ci/builds/`, `ci.runner`).

---

## Supported Telemetry Sources

- `file_event` — File access, read, create, modify, copy, move with sensitivity labels and DLP tags
- `archive_event` — Archive creation, source file counts, sizes, compression tools
- `usb_event` — USB device mounts, file copies, device IDs, and volume labels
- `proxy_upload` — HTTP/HTTPS proxy uploads, destination domains, URLs, and outbound bytes
- `cloud_upload` — Cloud storage uploads with provider and `approved_tenant` metadata
- `dns_query` — DNS query metadata with automatic subdomain Shannon entropy calculation

---

## Quick Start

```bash
cd Project_56_Data_Exfiltration_Detection_DLP_Analytics_Engine
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Generate synthetic datasets covering all 10 scenarios
python scripts/make_datasets.py

# 2. Ingest clean baseline telemetry and build user/host baselines
exfilguard ingest data/samples/baseline.jsonl
exfilguard baseline

# 3. Ingest evaluation telemetry (attack + benign) and run correlation
exfilguard ingest data/samples/attack.jsonl data/samples/benign.jsonl
exfilguard analyze
```

Or via `Makefile`:
```bash
make demo
```

### Generated Reports (`data/alerts/`)
- `alerts.json` — Machine-readable summary, correlated incidents, alerts, and ATT&CK tags
- `<severity>-<id>.md` & `incident-<severity>-<id>.md` — Triage and correlated incident investigation reports
- `exfilguard_dashboard.html` — Interactive SOC dashboard with severity filters, affected user transfer-volume summary, correlated incident sequences, and evidence timelines

---

## Testing & Linting

```bash
pytest --cov=exfilguard --cov-report=term-missing
ruff check src tests
```
