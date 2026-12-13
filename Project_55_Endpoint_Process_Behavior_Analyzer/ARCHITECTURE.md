# ProcGuard Architecture

## Data & Detection Flow

```
Telemetry (Sysmon Event ID 1 JSON / Linux auditd raw or JSON / Generic JSONL)
   │
   ▼  ingest/normalizers.py + ingest/pipeline.py
Normalized ProcessEvent (Pydantic v2 + SHA-256 deduplication)
   │
   ▼  storage.py (SQLite: events, baselines, alerts)
   ├──▶ baseline/builder.py
   │       HostBaseline (observed parent->child edges, exe directories, users)
   │
   └──▶ tree/builder.py
           ProcessForest (GUID-first + PID/PPID-fallback tree reconstruction)
               │
               ▼  detect/engine.py + detect/detectors.py
           9 Behavioral & Chain Detectors over ProcessContext
               │
               ▼  scoring.py + mapping/mitre.py
           Risk Score (0–100), Severity (Info–Critical), MITRE ATT&CK Mapping
               │
               ▼  report.py
           Markdown Triage Reports + alerts.json + Interactive HTML Dashboard
```

## Key Design Decisions

1. **GUID-First + Name-Checked PID/PPID Linking**: Sysmon `ParentProcessGuid` matches prevent PID-reuse collisions on Windows. On Linux `auditd` where GUIDs are absent, `(host, ppid)` resolves to the latest chronological parent with matching `parent_name` when present.
2. **Baseline-Aware + Rule-Driven Hybrid**: Known high-confidence attack indicators (encoded PowerShell, Office spawning shells, masqueraded `svchost.exe`) fire immediately, while novel parent-child edge detection waits for `min_baseline_samples` to avoid cold-start noise.
3. **Layered False-Positive Controls**: `Allowlist` supports trusted service accounts, trusted parent-child pairs (browsers, IDEs, `systemd`), trusted binary paths, and approved maintenance command patterns, paired with time-windowed alert suppression.
