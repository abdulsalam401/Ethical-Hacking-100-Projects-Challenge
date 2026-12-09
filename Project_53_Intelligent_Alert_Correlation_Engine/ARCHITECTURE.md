# Architecture — Intelligent Alert Correlation Engine

## 1. Scope

Project 53 is being built in milestones. This document describes the target
architecture and records the decisions already implemented.

**Milestone 1 (implemented):** environment, canonical schema, JSON/JSONL
ingestion, per-source normalization, validation, fingerprint-based
deduplication, quarantine, asset-criticality enrichment, conservative ATT&CK
mapping, CLI reporting, sample data, and tests.

**Milestone 2 (implemented):** five rule-based correlation patterns, entity and
time-window grouping, incident assembly, deterministic incident IDs,
severity/confidence/priority scoring with explainable components, chronological
timelines, ATT&CK technique/tactic rollups, duplicate-group evidence, JSON
investigation reports, and a self-contained HTML dashboard.

**Not yet implemented:** persistence, REST API, interactive server-backed
dashboard, Docker packaging, retention policy, and production access control.
Those components appear below as planned work.

## 2. System context

```text
Event sources                   Implemented                     Next milestones
─────────────                   ───────────                     ───────────────
SIEM exports ─┐
Windows logs ─┤                ┌─────────────┐
Sysmon ───────┼── JSON/JSONL ─▶│  Ingestion  │
Network IDS ──┤                │  pipeline   │
EDR ──────────┤                └──────┬──────┘
Auth logs ────┘                       │ normalized events
                                      ▼
                               ┌─────────────┐
                               │ Correlation │  dedupe → rules
                               │ entity/time │  → incidents
                               └──────┬──────┘
                                      ▼
                               ┌─────────────┐
                               │  Incidents  │  severity/confidence
                               │ score/rank  │  timeline/ATT&CK
                               └──────┬──────┘
                                      ▼
                         JSON report · HTML dashboard
                                      │
                                      ▼
                         FastAPI · PostgreSQL · Docker
```

Correlation produces investigation leads. It must not label every sequence a
confirmed attack.

## 3. Implemented ingestion flow

```text
file
  │
  ├─ read_records() ── stream lines or decode a JSON array
  │       │
  │       └─ oversize guard → quarantineable record
  │
  ├─ unwrap() ──────── envelope {source, record, ...} or bare record
  │
  ├─ source resolution ─ envelope source, record source, or CLI override
  │
  ├─ normalizer ────── vendor fields → canonical kwargs
  │
  ├─ NormalizedEvent ─ Pydantic validation + fingerprint
  │       │
  │       ├─ invalid ──────────────▶ quarantine JSONL
  │       └─ valid
  │              │
  │              ├─ fingerprint seen ─▶ duplicate counter
  │              └─ new ──────────────▶ accepted event / output sink
  │
  └─ IngestReport ─── counts, reasons, quarantine path
```

### Error policy

- A single bad line never stops the file.
- Failures are written to a timestamped `data/quarantine/quarantine-*.jsonl`
  with source file, line number, reason, and up to 4096 bytes of the raw line.
- `--strict` raises immediately after recording the failure.
- The CLI exits with status `2` if any input was quarantined.

## 4. Canonical schema

`src/correngine/schema/events.py` defines the only event shape used downstream.

| Group | Fields |
| --- | --- |
| Identity | `event_id`, `ingest_time`, `event_time`, `source_type`, `source_name`, `source_record_id` |
| Classification | `category`, `action`, `outcome`, `severity` |
| Asset | `host`, `host_ip`, `asset_criticality` |
| Identity context | `user`, `user_domain` |
| Technical context | `process`, `network`, `file` |
| Detection | `mitre_techniques` |
| Provenance | `raw`, `fingerprint` |

Design rules:

1. **Closed vocabularies.** Source types, categories, outcomes, severity, and
   asset criticality are enums.
2. **Strict fields.** `extra="forbid"` catches normalizer drift instead of
   silently discarding fields.
3. **UTC everywhere.** ISO-8601, epoch seconds, and epoch milliseconds are
   accepted; naive timestamps are interpreted as UTC.
4. **IP hygiene.** Invalid IPs fail validation. Loopback and missing sentinel
   values become `None` so they do not create false correlation links.
5. **Provenance retained.** The raw source record is kept for analyst review.
6. **Deterministic identity.** `event_id` and `ingest_time` are volatile and are
   excluded from the fingerprint.

## 5. Source normalization

| Source | Input | Notes |
| --- | --- | --- |
| `windows_security` | EventID 4624/4625/4634/4648/4672/4688/4720/4728/4732/7045 | Maps logon, privilege, process, and service events. Unknown IDs are quarantined. |
| `sysmon` | EventID 1/3/7/11/13/22 | Process image basename, SHA-256, outbound network context, DNS query, file creation. |
| `network_ids` | Signature, sensor, 5-tuple, destination host | Signature heuristics classify port scan, C2 beacon, or generic IDS alert. |
| `edr` | Host, severity, threat, file path/hash/action | Produces a malware detection event with file evidence. |
| `auth_log` | Service, user, source IP, status | SSH and generic logon outcomes; unknown status becomes `unknown`. |
| `siem_export` | Explicit category/action/outcome/severity | Generic flattened SIEM adapter; optional process/network/file blocks; explicit ATT&CK IDs are preserved. |

Normalizers return canonical keyword arguments only. They never assign event
IDs or ingest times, and they never invent missing host, time, or source values.

## 6. Deduplication

The fingerprint is SHA-256 over this ordered identity tuple:

```text
source_type, event_time, category, action, outcome, host, user,
process.name, process.pid, network.src_ip, network.dst_ip,
network.dst_port, file.path
```

Properties:

- Replaying the same file is idempotent within a pipeline run.
- Volatile provenance (`event_id`, `ingest_time`, raw vendor JSON) does not
  change identity.
- Events with different timestamps are distinct, even when they describe a
  repeated pattern. Repetition is signal for correlation, not something to
  erase during ingestion.
- Deduplication state spans files when one `IngestionPipeline` instance handles
  multiple inputs. `--no-dedupe` disables suppression.

Future milestones should persist fingerprints in the database with a unique
constraint so idempotency survives process restarts.

## 7. Asset criticality

`data/asset_inventory.json` maps lowercase hostnames to `low`, `medium`, `high`,
or `critical`. Unknown hosts default to `medium`; absence of an inventory is not
treated as evidence of low importance.

## 8. MITRE ATT&CK mapping

Mappings are intentionally small and high-confidence:

| Observed action | Technique |
| --- | --- |
| Windows failed logon | T1110 |
| Special privileges assigned | T1078 |
| Group member added | T1098 |
| Service installed | T1543.003 |
| Sysmon process create | T1059 |
| Sysmon network connect | T1071 |
| Sysmon DNS query | T1071.004 |
| IDS port scan | T1046 |
| IDS C2 beacon | T1071 |
| EDR malware detected | T1204 |

Action-specific mappings win. Category fallbacks provide context only. Generic
SIEM exports may pass explicit, validated technique IDs. The schema enforces
`T####` or `T####.###` syntax and sorts/de-duplicates the list.

## 9. Implemented correlation engine (Milestone 2)

Correlation operates on normalized events, never on raw alerts. `correngine
correlate` ingests files with pipeline dedupe disabled, then lets the
correlation engine perform its own duplicate grouping so both unique events and
suppressed-copy evidence can be reported.

### Entity keys

- Host: `host`, `host_ip`
- User: `user` (with domain retained on the event)
- Network: `src_ip`, `dst_ip`, `dst_port`, `domain`
- Process: `process.name`, PID, hash
- File: `file.path`, hash
- Technique overlap as supporting evidence

### Duplicate handling

Before rules run, events are grouped by their SHA-256 fingerprint. One
representative event per group is kept, and each extra copy increments
`duplicate_events_suppressed`. A `DuplicateGroup` records the fingerprint,
copy count, action, host, first-seen time, contributing source types, and every
event ID. This gives analysts explicit proof that duplicate alerts were
collapsed rather than silently dropped.

### Time-window rules

All rules use the densest qualifying trailing window (`_best_window`) so a full
burst is grouped rather than truncated at the threshold.

| Rule ID | Sequence | Window | Threshold |
| --- | --- | --- | --- |
| `brute_force_then_success` | Failures followed by a success for the same host/user/source IP | 15 min | ≥5 failures |
| `repeated_hostile_ip` | One external source IP alerts across multiple hosts | 30 min | ≥3 events and ≥2 hosts |
| `malware_then_beacon` | Malware detection followed by repeated outbound connections from the same host | 30 min | ≥2 connections to one destination |
| `privilege_burst` | Privilege-related events for one user | 15 min | ≥3 events |
| `persistent_network_activity` | Repeated C2 beacons from one source to one destination | 30 min | ≥3 events |

Each match retains the exact supporting events and a stable entity `key`.
Incident IDs are deterministic: `INC-` plus the first 10 hex characters of
`sha256(rule_id|key)`, so re-running the same input yields the same incident ID.

### Incident evidence

Every incident stores its event IDs, matched rule, entity set, first/last seen
timestamps, duration, chronological timeline, ATT&CK techniques and tactics,
score components, confidence components, and recommended investigation steps.
This is the audit trail an analyst needs before acting.

### Scoring

```text
priority = 0.35 × severity
         + 0.30 × confidence
         + 0.20 × asset criticality
         + 0.15 × frequency
```

- **Severity:** highest event severity with a rule-specific safety floor.
- **Confidence:** additive rule strength, evidence volume, source diversity,
  entity overlap, and ATT&CK support, capped at 99.0 and labelled
  low/medium/high.
- **Frequency:** `min(100, 40 + 8 × event_count)`, capped to keep alert floods
  from dominating the queue.
- **Asset criticality:** highest criticality among involved hosts.
- **Priority labels:** P1 Critical ≥85, P2 High ≥70, P3 Medium ≥50, P4 Low.

Scores are transparent, not ground truth. Every component carries an input
value, weight, resulting points, and a written rationale that is reproduced in
the JSON report and HTML dashboard.

### Reports

- **JSON** (`data/reports/incidents.json`): full `CorrelationResult` plus
  ingestion reports, suitable for automation or later API storage.
- **HTML** (`data/reports/incident_dashboard.html`): one self-contained file
  with KPI cards, duplicate evidence, ingestion summary, per-incident timelines,
  score tables, ATT&CK rollups, and client-side search/severity/priority
  filtering. All untrusted text is HTML-escaped.

### Measured results

`make evidence` over the seven primary datasets processes 32 events into five
incidents with no duplicates. `09_duplicate_alerts.jsonl` processes 8 events,
suppresses 2 duplicates, and produces 1 incident. Exact rankings and scores are
recorded in [docs/CORRELATION_RESULTS.md](docs/CORRELATION_RESULTS.md).

## 10. Planned service architecture

The current milestone ships a CLI plus static JSON/HTML artifacts. The next
milestones add a service layer without changing the event or incident
contracts:

- **FastAPI:** ingestion status, incident list/detail, timeline, report export.
- **PostgreSQL + SQLAlchemy:** events, fingerprints, incidents, evidence links,
  rule runs, and score components.
- **Interactive dashboard:** incident queue backed by the API, filters, entity
  pivots, timeline, evidence panel. The current static dashboard is the visual
  and data contract this UI will consume.
- **Reports:** the deterministic JSON and self-contained HTML writers already
  exist and will be reused by the API.
- **Docker:** application and database services with health checks.
- **Operational concerns:** structured logs, idempotent ingestion, pagination,
  retention policy, and access control before production use.

## 11. Security and privacy considerations

- Treat all ingested telemetry as sensitive. Raw records may contain usernames,
  hostnames, IPs, command lines, and file paths.
- Quarantine is not a safe disposal mechanism; it may contain malicious or
  sensitive content and should be access-controlled and rotated.
- File hashes and paths are evidence, not proof of malice.
- No automatic containment or blocking action is part of this project.
- The sample data is synthetic and uses documentation/private-use IP ranges.
- Correlation rules can produce false positives and false negatives. Analysts
  remain responsible for validation.

## 12. Testing strategy

Current tests (65 passing, 95% statement coverage):

- Schema parsing, timezone handling, IP rejection, strict extra fields, and
  fingerprint determinism.
- Normalizer coverage for every declared source type, including unmapped and
  malformed inputs.
- Reader behavior for JSON arrays, JSONL, oversize lines, and invalid records.
- Pipeline deduplication, no-dedupe mode, source override, output sinks,
  strict mode, and quarantine contents.
- Asset-criticality enrichment.
- CLI JSON reporting, combined output, and exit code `2`.
- Correlation rules and their exact event counts, severity, confidence,
  priority, entities, ATT&CK mappings, and chronological timelines.
- Benign activity producing zero incidents and combined scenarios ranking in
  descending priority order.
- Duplicate grouping: suppressed counts, deterministic incident IDs, and the
  retain-duplicates mode.
- Score transparency: priority components sum to the priority score and
  confidence components sum to the confidence score.
- JSON and HTML report generation, timeline/score rendering, and HTML escaping
  of untrusted entity text.
- External-IP classification for correlation entity matching.
- `correngine correlate` output, `--json-out`/`--html-out` artifacts, duplicate
  evidence, and quarantine exit code.

Future tests will add API contract tests, database integration tests, and
browser-based dashboard smoke tests.
