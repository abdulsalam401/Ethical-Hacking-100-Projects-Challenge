# AuthGuard Architecture

## Pipeline Overview

```
Raw Logs (JSONL / JSON / CSV / sshd syslog)
   │
   ▼  ingest/normalizers.py + ingest/pipeline.py
Normalized AuthEvent (Pydantic v2 + SHA-256 fingerprint deduplication)
   │
   ▼  storage.py (SQLite: events, baselines, alerts)
   ├──▶ baseline/builder.py + baseline/stats.py
   │       Per-user Baseline (circular mean hour, resultant R, countries, /24 prefixes, devices)
   │
   └──▶ detect/engine.py + detect/detectors.py
           Pure-function detectors over immutable Context
           ├── Volumetric: brute_force, password_spray
           ├── Sequence / Geo: success_after_failures, impossible_travel
           └── Novelty: unusual_time, new_device, new_ip, unusual_country
                   │
                   ▼  scoring.py + mapping/mitre.py
               Risk Score (0–100) + Severity + MITRE ATT&CK
                   │
                   ▼  report.py
               Markdown Triage Reports + alerts.json + HTML SOC Dashboard
```

## Module Responsibilities

- `authguard.schema`: Strict Pydantic models (`AuthEvent`), timestamp/IP/username normalization (`DOMAIN\user` and `user@domain` folded to lowercase `user`), and deterministic event fingerprinting.
- `authguard.ingest`: Pluggable source normalizers (`windows_security`, `ssh_log`, `web_idp`, `json_generic`) and multi-format ingestion pipeline (`.jsonl`, `.json`, `.csv`, raw `sshd` `.log`).
- `authguard.geo`: Longest-prefix IPv4/IPv6 CIDR lookup (`GeoResolver`), Haversine great-circle distance, and UTC-to-local hour conversion.
- `authguard.baseline`: Circular hour-of-day statistics (`mean_resultant`, `hour_distance`) and per-user baseline builder/serializer.
- `authguard.detect`: Pure detector functions (`Detector` protocol) operating on a per-event `Context`, orchestrated by `Engine` with learning-mode gating, allowlist checks, and time-bucketed suppression.
- `authguard.scoring` & `authguard.mapping`: Weighted risk aggregation (clamped 0–100), severity classification, and MITRE ATT&CK technique mapping.
- `authguard.storage`: SQLite persistence with duplicate-fingerprint rejection and baseline-window tracking (`baselined` flag) so baseline training events are cleanly separated from newly ingested detection targets.
- `authguard.report`: Markdown investigation reports, JSON export, and standalone HTML dashboard.
