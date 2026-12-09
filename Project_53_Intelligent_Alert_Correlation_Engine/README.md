# Project 53 — Intelligent Alert Correlation Engine

A Python-based SOC incident correlation and prioritization platform. It ingests
multi-vendor security telemetry, validates and normalizes it, suppresses exact
duplicates, correlates related alerts by time window and shared entities, and
produces ranked incidents with timelines, ATT&CK context, and investigation
reports.

> **Status: Milestones 1 and 2 complete.**
> Ingestion, normalization, deduplication, rule-based correlation, incident
> scoring, timelines, ATT&CK rollups, JSON reports, and a static HTML dashboard
> are implemented and tested. Persistence, FastAPI, PostgreSQL, and Docker are
> planned next.

Correlation output is an **investigation lead**, not an automatic declaration of
compromise.

## Why this exists

A SOC can receive thousands of alerts per day. Many are duplicates, and many
others are different symptoms of the same activity: failed logons, an IDS scan,
malware execution, and outbound beaconing may all belong to one incident.
Analysts lose time opening each alert in isolation.

This engine groups related alerts, preserves the supporting evidence, explains
the score, and ranks the resulting incidents so an analyst knows where to start.

## Dashboard preview

![SOC incident correlation dashboard](docs/dashboard.png)

The dashboard is generated from the same JSON evidence used by the CLI. It
includes priority/severity/confidence badges, entity pivots, ATT&CK techniques,
score breakdowns, per-incident timelines, duplicate evidence, and client-side
search/filtering. It has no external asset dependencies.

## What works today

- JSON array and JSONL/NDJSON ingestion with streaming reads.
- Normalization for Windows Security, Sysmon, Network IDS, EDR, auth logs, and
  generic SIEM exports.
- Strict Pydantic validation with one canonical event model.
- Deterministic SHA-256 fingerprints and explicit duplicate-alert grouping.
- Five correlation rules covering the required SOC scenarios.
- Entity and time-window correlation over hosts, users, source/destination IPs,
  processes, files, and network destinations.
- Incident severity, confidence, and priority scoring with explainable
  components.
- Chronological incident timelines with event-level ATT&CK mappings.
- Conservative ATT&CK technique and tactic rollups.
- JSON investigation reports and a self-contained HTML dashboard.
- Asset-criticality enrichment, durable quarantine, CLI reporting, and 65 tests
  at 95% statement coverage.

## Architecture

```text
JSON / JSONL files
       │
       ▼
┌──────────────┐    ┌────────────────┐    ┌──────────────┐    ┌────────────┐
│   Readers    │───▶│  Normalizers   │───▶│  Validation  │───▶│ Fingerprint│
│ JSON/JSONL   │    │ vendor fields  │    │  Pydantic    │    │ + dedupe   │
└──────────────┘    └────────────────┘    └──────────────┘    └─────┬──────┘
                                                │                  │
                                                │ rejected         │ unique events
                                                ▼                  ▼
                                         ┌─────────────┐    ┌────────────────┐
                                         │ Quarantine  │    │   Correlation  │
                                         │ JSONL       │    │ time + entity  │
                                         └─────────────┘    └───────┬────────┘
                                                                    │
                                          ┌─────────────────────────┼─────────────────────┐
                                          ▼                         ▼                     ▼
                                   ┌─────────────┐          ┌──────────────┐      ┌─────────────┐
                                   │  Incidents  │          │   Scoring    │      │  Timeline   │
                                   │  grouping   │          │ explainable  │      │  + ATT&CK   │
                                   └──────┬──────┘          └──────────────┘      └─────────────┘
                                          │
                                          ▼
                              JSON report · HTML dashboard
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and
[docs/CORRELATION_RESULTS.md](docs/CORRELATION_RESULTS.md) for details and
measured results.

## Quick start

Requires Python 3.11 or newer. Tested on Python 3.14.8.

```bash
cd Project_53_Intelligent_Alert_Correlation_Engine
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Generate correlation evidence and reports

```bash
make evidence
```

This runs all primary scenarios, writes:

```text
data/reports/incidents.json
data/reports/incident_dashboard.html
data/reports/duplicates.json
data/reports/duplicate_dashboard.html
```

Open the dashboard on Kali:

```bash
xdg-open data/reports/incident_dashboard.html
```

### Run correlation directly

```bash
correngine correlate \
  data/samples/01_failed_then_success.jsonl \
  data/samples/02_repeated_hostile_ip.jsonl \
  data/samples/03_malware_then_beacon.jsonl \
  data/samples/04_privilege_chain.jsonl \
  data/samples/05_persistent_activity.jsonl \
  data/samples/06_benign_noise.jsonl \
  data/samples/08_siem_export.jsonl \
  --json-out data/reports/incidents.json \
  --html-out data/reports/incident_dashboard.html
```

### Demonstrate duplicate suppression

```bash
correngine correlate data/samples/09_duplicate_alerts.jsonl
```

Expected:

```text
events_processed: 8
unique_events: 6
duplicate_events_suppressed: 2
incident_count: 1
```

### Run the ingestion demo

```bash
make demo
```

`07_malformed.jsonl` is expected to report `accepted: 1`, `quarantined: 6`, and
exit with status `2`. The quarantine JSONL preserves the raw line and exact
rejection reason; the pipeline never silently drops a record.

## Correlation rules

| Rule | Required sequence | Window | Threshold |
| --- | --- | --- | --- |
| `brute_force_then_success` | Failed authentication followed by success for the same host/user/source IP | 15 min | ≥5 failures |
| `repeated_hostile_ip` | One external IP triggers alerts across multiple hosts | 30 min | ≥3 events and ≥2 hosts |
| `malware_then_beacon` | Malware detection followed by repeated outbound connections from the same host | 30 min | ≥2 connections to one destination |
| `privilege_burst` | Multiple privilege-related events for one user | 15 min | ≥3 events |
| `persistent_network_activity` | Repeated C2 beacon detections from one source to one destination | 30 min | ≥3 events |

Each incident retains the exact supporting event IDs, a chronological timeline,
shared entities, and ATT&CK techniques. Rules use the densest qualifying time
window, so a full burst is grouped instead of truncated at the threshold.

## Incident prioritization

Priority is a weighted, explainable score:

```text
priority = 0.35 × severity
         + 0.30 × confidence
         + 0.20 × asset criticality
         + 0.15 × frequency
```

- **Severity:** highest event severity, with a rule-specific safety floor.
- **Confidence:** rule strength, evidence volume, source diversity, entity
  overlap, and ATT&CK support.
- **Asset criticality:** highest criticality of any involved host.
- **Frequency:** related-event count, capped to prevent alert spam from
  dominating the queue.
- **Priority labels:** P1 Critical ≥85, P2 High ≥70, P3 Medium ≥50, P4 Low.

Every score component and confidence component is stored in the JSON report and
displayed in the HTML dashboard.

## Measured scenario results

Command: `make evidence`

| Rank | Incident | Rule | Severity | Confidence | Priority | Events |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Malware followed by outbound beaconing | `malware_then_beacon` | Critical | 99.0% | P1 Critical (89.95) | 5 |
| 2 | Failed logons followed by success | `brute_force_then_success` | High | 95.0% | P2 High (82.95) | 6 |
| 3 | Repeated privilege changes | `privilege_burst` | High | 85.0% | P2 High (82.55) | 4 |
| 4 | Repeated hostile source IP | `repeated_hostile_ip` | High | 97.0% | P2 High (82.35) | 5 |
| 5 | Persistent C2 beacon activity | `persistent_network_activity` | High | 93.0% | P2 High (81.15) | 5 |

The benign-noise dataset produces zero incidents. Combined scenario ingestion
processed 32 events and produced five incidents. Full evidence is recorded in
[docs/CORRELATION_RESULTS.md](docs/CORRELATION_RESULTS.md).

## Sample datasets

| Dataset | Scenario | Expected result |
| --- | --- | --- |
| `01_failed_then_success.jsonl` | Failed-logon burst followed by success | 1 incident, 6 events |
| `02_repeated_hostile_ip.jsonl` | One hostile IP touching several hosts | 1 incident, 5 events |
| `03_malware_then_beacon.jsonl` | Malware detection plus repeated outbound connections | 1 P1 incident, 5 events |
| `04_privilege_chain.jsonl` | Repeated privilege events for one account | 1 incident, 4 events |
| `05_persistent_activity.jsonl` | Repeated C2 beacon alerts | 1 incident, 5 events |
| `06_benign_noise.jsonl` | Benign day-to-day activity | 0 incidents |
| `07_malformed.jsonl` | Validation failure and quarantine coverage | 1 accepted, 6 quarantined |
| `08_siem_export.jsonl` | Explicit SIEM categories/actions/techniques | 2 accepted, 0 incidents |
| `09_duplicate_alerts.jsonl` | Exact duplicate alert replay | 2 duplicates suppressed, 1 incident |

The data is synthetic and uses only documentation or private-use address
ranges. See [data/samples/README.md](data/samples/README.md).

## Canonical event model

Every accepted record becomes a `NormalizedEvent`:

```json
{
  "event_id": "1b64551d-13c6-4d55-9b0e-55fe63f1fce7",
  "ingest_time": "2026-12-09T12:00:00Z",
  "event_time": "2026-12-08T03:14:02.441000Z",
  "source_type": "windows_security",
  "source_name": "Security",
  "category": "authentication",
  "action": "logon_failure",
  "outcome": "failure",
  "severity": "medium",
  "host": "ws-fin-014.corp.local",
  "host_ip": "203.0.113.44",
  "asset_criticality": "high",
  "user": "j.rivera",
  "user_domain": "CORP",
  "process": null,
  "network": {"src_ip": "203.0.113.44"},
  "file": null,
  "mitre_techniques": ["T1110"],
  "fingerprint": "…",
  "raw": {"EventID": 4625, "…": "…"}
}
```

Validation is intentionally strict. Unknown fields, malformed IPs, unmapped
event IDs, missing hosts, and ambiguous timestamps are quarantined rather than
guessed. The original vendor record remains in `raw` for investigation.

## Development

```bash
source .venv/bin/activate
make install
make test       # pytest with coverage
make lint       # ruff
make format     # ruff format + safe fixes
```

### Test results

```text
65 passed
TOTAL coverage: 95%
Ruff: All checks passed
```

The suite covers schema validation, fingerprint stability, all six normalizers,
JSON/JSONL readers, deduplication, quarantine contents, all five correlation
rules, entity linking, score transparency, timelines, MITRE rollups, HTML
escaping, CLI reporting, JSON/HTML report generation, and every sample dataset.

## Project layout

```text
Project_53_Intelligent_Alert_Correlation_Engine/
├── README.md
├── ARCHITECTURE.md
├── pyproject.toml
├── Makefile
├── .gitignore
├── docs/
│   ├── CORRELATION_RESULTS.md
│   └── dashboard.png
├── src/correngine/
│   ├── config.py
│   ├── cli.py
│   ├── schema/{enums.py,events.py}
│   ├── ingestion/{readers.py,normalizers.py,pipeline.py,quarantine.py}
│   ├── correlation/{entities.py,models.py,rules.py,scoring.py,engine.py}
│   ├── mapping/mitre.py
│   └── reporting/{json_report.py,html.py}
├── data/
│   ├── asset_inventory.json
│   ├── samples/*.jsonl
│   ├── normalized/
│   ├── reports/
│   └── quarantine/
└── tests/
```

## Roadmap

- [x] **Milestone 1:** Environment, schema, ingestion, validation, dedupe,
  quarantine, ATT&CK mapping, sample data, tests.
- [x] **Milestone 2:** Entity/time correlation, incident assembly, timelines,
  severity/confidence/priority scoring, duplicate evidence, JSON/HTML reports,
  dashboard.
- [ ] **Milestone 3:** FastAPI service, PostgreSQL/SQLAlchemy persistence,
  incident APIs.
- [ ] **Milestone 4:** Interactive dashboard backed by the API, report exports,
  analyst workflow.
- [ ] **Milestone 5:** Docker packaging, performance testing, retention policy,
  end-to-end operational documentation.

## Defensive-use notice

This project is intended for defensive security education, detection
engineering, and authorized SOC lab work. The included data is synthetic.
Correlation rules can produce false positives and false negatives; analysts
remain responsible for validation. Do not point ingestion at production
telemetry without an approved data-handling and privacy review.

## License

MIT. See the repository-level [LICENSE](../LICENSE).
