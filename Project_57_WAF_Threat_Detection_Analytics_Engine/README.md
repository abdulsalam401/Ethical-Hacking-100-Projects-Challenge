# WAFSentinel — Web Application Firewall Threat Detection & Analytics Engine (Project #57)

A Python-based WAF log analytics and SOC investigation platform that normalizes ModSecurity, AWS WAF, Cloudflare WAF, and generic reverse-proxy logs, learns per-application and per-IP HTTP baselines, detects nine web/API attack categories with contextual scoring, reconstructs multi-category source-IP attack timelines, and generates JSON, Markdown, and interactive HTML SOC dashboards.

---

## Architecture Overview

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) and [`docs/DETECTION_RULES.md`](./docs/DETECTION_RULES.md).

```
WAF Logs (ModSecurity / AWS WAF / Cloudflare / Proxy JSON/JSONL)
   │
   ▼  parsers/waf.py + ingest/pipeline.py (normalized WafEvent + SHA-256 dedup)
   ▼  storage.py (SQLite: events, baselines, alerts, campaigns)
   ├──▶ analytics/baseline.py (per-app & per-IP rates, endpoint methods, status dist)
   └──▶ detection/engine.py + detectors.py (9 evidence-based detectors)
           │
           ▼  scoring/risk.py + correlation/timeline.py (blocked vs allowed + campaigns)
           ▼  reporting/reports.py + dashboard/html.py (JSON, Markdown, HTML)
```

---

## Supported WAF Formats & Parser Architecture

Each log source is handled by a pluggable parser registered in `PARSERS` (`src/wafsentinel/parsers/waf.py`) and normalized into a strict Pydantic v2 `WafEvent` (`src/wafsentinel/schema/events.py`) with SHA-256 deduplication in `src/wafsentinel/ingest/pipeline.py`:

| Format | `source` Key | Key Extracted Fields |
|---|---|---|
| **ModSecurity** | `modsecurity` | `transaction.client_ip`, `request.method`, `request.uri`, `request.body`, `response.http_code`, `messages[].details.ruleId`, `action` |
| **AWS WAF** | `aws_waf` | `timestamp` (epoch ms), `httpRequest.clientIp`, `httpMethod`, `uri`, `args`, `headers`, `terminatingRuleId`, `action` |
| **Cloudflare WAF** | `cloudflare_waf` | `Datetime`, `ClientIP`, `ClientRequestMethod`, `ClientRequestURI`, `ClientRequestHost`, `EdgeResponseStatus`, `Action`, `RuleID`, `Description` |
| **Generic Proxy** | `generic_proxy` | `timestamp`, `src_ip`, `method`, `uri`, `host`, `user_agent`, `status`, `waf_action`, `rule_id`, `rule_message`, `body` |

---

## Detection Logic & False-Positive Controls

- **Nine Attack Categories**: SQL Injection (`T1190`), XSS (`T1190`, `T1059.007`), Path Traversal (`T1190`, `T1083`), Remote File Inclusion (`T1190`, `T1105`), SSRF (`T1190`, `T1090`), Command Injection (`T1059`), API Abuse (`T1190`, `T1499`), Scanner Activity (`T1595.002`, `T1595.003`), and HTTP Protocol Abuse (`T1190`, `T1499`).
- **Contextual Risk Scoring**: Distinguishes `block` (`0.85x` score multiplier) from `allow`/`log` requests returning `< 400` (`+10` breach-urgency bonus).
- **False-Positive Handling**: Structural multi-indicator regexes avoid alerting on normal English prose (`"select"`, `"union"`) or harmless query strings; [`data/allowlist.json`](./data/allowlist.json) handles trusted IPs, approved webhook domains, and editor/docs endpoint exemptions.

---

## Sample Datasets

Generated deterministically via `python scripts/make_datasets.py`:
- `data/samples/baseline.jsonl` (**120 events**): 24 hours of normal website browsing and multi-method API traffic (`GET`, `POST`, `PUT`) across ModSecurity, AWS WAF, Cloudflare WAF, and reverse-proxy logs.
- `data/samples/attack.jsonl` (**41 events**): Covers SQLi (ModSecurity blocked), XSS (Cloudflare logged), Path Traversal, SSRF (`169.254.169.254`), Command Injection, sensitive path scanning (`Nuclei`), API abuse (unexpected `DELETE` + 21-request burst), and a multi-category campaign from `198.51.100.77` (`sqlmap` + SQLi + RFI + CRLF/smuggling + command injection).
- `data/samples/benign.jsonl` (**7 events**): Covers normal browsing, normal API methods, and attack-like legitimate traffic (English prose on `/api/v1/docs/render`, approved webhook `https://docs.corp.example/guide`, and `?sort=desc&select=summary`).

---

## Quick Start & Verification

```bash
cd Project_57_WAF_Threat_Detection_Analytics_Engine
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Clean end-to-end run (or `make demo`)
rm -f wafsentinel.db data/alerts/*.md data/alerts/*.json data/alerts/*.html
python scripts/make_datasets.py

wafsentinel ingest data/samples/baseline.jsonl
wafsentinel baseline
wafsentinel ingest data/samples/attack.jsonl data/samples/benign.jsonl
wafsentinel analyze

# Automated tests & linter
pytest --cov=wafsentinel --cov-report=term-missing
ruff check src tests
```

Generated outputs in `data/alerts/`:
- `alerts.json` — Machine-readable summary, source campaigns, and alerts
- `<severity>-<id>.md` & `campaign-<severity>-<id>.md` — SOC investigation & timeline reports
- `wafsentinel_dashboard.html` — Interactive HTML SOC dashboard
