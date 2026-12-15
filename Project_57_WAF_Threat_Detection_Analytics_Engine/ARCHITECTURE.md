# WAFSentinel Architecture

## Pipeline

```
WAF Telemetry (ModSecurity / AWS WAF / Cloudflare WAF / Reverse Proxy)
   │
   ▼  parsers/waf.py + ingest/pipeline.py
Normalized WafEvent (Pydantic v2 + IP validation + SHA-256 deduplication)
   │
   ▼  storage.py (SQLite: events, baselines, alerts, campaigns)
   ├──▶ analytics/baseline.py
   │       Per-app & per-IP baselines (request rates, endpoint HTTP methods, status dist)
   │
   └──▶ detection/engine.py + detection/detectors.py
           9 Evidence-Based Detectors (URL/HTML-decoded + allowlists + suppression)
               │
               ▼  scoring/risk.py + correlation/timeline.py
           Contextual Risk Score (blocked vs allowed) + Source-IP Attack Campaigns
               │
               ▼  mapping/mitre.py + reporting/reports.py + dashboard/html.py
           JSON Findings, Markdown Triage Reports & Interactive HTML SOC Dashboard
```
