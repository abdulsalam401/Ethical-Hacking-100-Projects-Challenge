# ExfilGuard Architecture

## Pipeline

```
JSON / JSONL Telemetry (file, archive, usb, proxy, cloud, dns)
   │
   ▼  ingest/normalizers.py + ingest/pipeline.py
Normalized ExfilEvent (Pydantic v2 + SHA-256 deduplication)
   │
   ▼  storage.py (SQLite: events, baselines, alerts, incidents)
   ├──▶ baseline/builder.py + baseline/stats.py
   │       Per-user & per-host baselines (upload mean/std, file-access rate,
   │       observed domains/dirs, circular working-hour stats)
   │
   └──▶ detect/engine.py + detect/detectors.py
           7 Single-Stage Behavioral & DLP Detectors (with allowlist & suppression)
               │
               ▼  correlate/engine.py
           Multi-Stage Exfiltration Correlation (collection -> staging -> archive -> transfer)
               │
               ▼  scoring.py + mapping/mitre.py + report.py
           Risk Score (0–100), MITRE ATT&CK, JSON, Markdown Reports & HTML Dashboard
```

## False-Positive & Contextual Controls

1. **Baseline-Scaled Thresholds**: Outbound upload and file-access thresholds scale dynamically against each user's historical baseline (`mean_upload_bytes * multiplier`, `mean_files_per_window * multiplier`).
2. **Authorized Bulk Workflows**: `data/allowlist.json` exempts approved administrators (`admin.ops`, `svc_backup`) performing authorized transfers to approved destinations (`s3-corp-dr.example.com`) within approved byte budgets.
3. **Contextual Workspace Filtering**: Automated CI/build directories (`/opt/ci/builds/`, `C:\builds\`) accessing or compressing `public` artifacts do not trigger collection or archive alerts.
4. **Approved Cloud Tenants**: Corporate cloud uploads (`approved_tenant=True` + approved corporate domains) for routine `internal`/`public` documents are treated as benign.
