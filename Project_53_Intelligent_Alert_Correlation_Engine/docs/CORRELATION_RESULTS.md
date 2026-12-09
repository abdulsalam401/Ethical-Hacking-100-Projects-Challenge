# Correlation Results — Project 53

This document records the measured evidence for the correlation engine. Every
number below is reproducible from the commands shown. All data is synthetic and
uses documentation or private-use address ranges.

- **Correlation engine test output:** 65 tests passing, 95% statement coverage.
- **Scenarios:** all three required scenarios plus two additional rules.
- **Duplicate detection:** 8 events in, 6 unique, 2 duplicates suppressed.
- **Incidents:** five ranked incidents with severity, confidence, and priority.
- **Reports:** JSON investigation reports and a self-contained HTML dashboard.

Reproduce everything with:

```bash
cd Project_53_Intelligent_Alert_Correlation_Engine
source .venv/bin/activate
make evidence
make test
make lint
```

`make evidence` is equivalent to:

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

correngine correlate data/samples/09_duplicate_alerts.jsonl \
  --json-out data/reports/duplicates.json \
  --html-out data/reports/duplicate_dashboard.html
```

---

## 1. Combined correlation result

```text
events_processed:            32
unique_events:               32
duplicate_events_suppressed: 0
incident_count:              5
rule_counts:
  brute_force_then_success:      1
  malware_then_beacon:           1
  persistent_network_activity:   1
  privilege_burst:               1
  repeated_hostile_ip:           1
```

The benign-noise dataset produces zero incidents and does not pollute the
queue. The combined run produces exactly one incident per rule and ranks them
in descending priority order.

## 2. Incident creation results

| Rank | Incident ID | Rule | Severity | Confidence | Priority | Score | Events | Duration |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `INC-307B1B67E9` | `malware_then_beacon` | Critical | 99.0% high | P1 Critical | 89.95 | 5 | 4.2 min |
| 2 | `INC-33092EE4C2` | `brute_force_then_success` | High | 95.0% high | P2 High | 82.95 | 6 | 1.0 min |
| 3 | `INC-96D25DB314` | `privilege_burst` | High | 85.0% high | P2 High | 82.55 | 4 | 1.3 min |
| 4 | `INC-851DB05BA0` | `repeated_hostile_ip` | High | 97.0% high | P2 High | 82.35 | 5 | 20 sec |
| 5 | `INC-7F665BEFC0` | `persistent_network_activity` | High | 93.0% high | P2 High | 81.15 | 5 | 6.0 min |

### Scenario 1 — Failed logins followed by success

`INC-33092EE4C2` — `brute_force_then_success`

```text
5 failed logons from 203.0.113.44 were followed by a successful
authentication for j.rivera on ws-fin-014.corp.local within 1.0 minutes.
```

- Entities: host `ws-fin-014.corp.local`, user `j.rivera`, source `203.0.113.44`.
- ATT&CK: `T1110` (Brute Force), `T1078` (Valid Accounts).
- Tactics: Credential Access, Persistence / Privilege Escalation.
- Timeline: five `logon_failure` events from 03:14:02 to 03:14:41, then
  `logon_success` at 03:15:03.
- Severity High (75.0), confidence 95.0%, priority P2 High (82.95).

### Scenario 2 — Repeated hostile IP activity

`INC-851DB05BA0` — `repeated_hostile_ip`

```text
External source 198.51.100.23 triggered 5 alerts across 4 hosts within
20 seconds. Observed actions: logon_failure, port_scan.
```

- Hosts: `ws-fin-014`, `ws-fin-022`, `ws-hr-003`, `jump-01`.
- ATT&CK: `T1046` (Network Service Discovery), `T1110` (Brute Force).
- Tactics: Discovery, Credential Access.
- Timeline: four `port_scan` events against ports 445/3389/22, then a
  `logon_failure` against `jump-01`.
- Severity High (75.0), confidence 97.0%, priority P2 High (82.35).

### Scenario 3 — Malware detection followed by beaconing

`INC-307B1B67E9` — `malware_then_beacon`

```text
Trojan:Win32/Emotet on ws-fin-014.corp.local was followed by 3 outbound
connections to 185.199.110.153:8443 within 4.2 minutes.
```

- Entities: host `ws-fin-014.corp.local`, user `j.rivera`,
  process `invoice_2026.exe`, source `10.20.4.11`, destination
  `185.199.110.153:8443`.
- ATT&CK: `T1204` (User Execution), `T1071` (Application Layer Protocol),
  `T1059` (Command and Scripting Interpreter).
- Tactics: Execution, Command and Control.
- Timeline: `process_create` at 14:31:01, `malware_detected` at 14:31:02,
  then three `network_connect` events at 14:31:14, 14:33:14, 14:35:15.
- Severity Critical (95.0), confidence 99.0%, priority P1 Critical (89.95).
- This is the only P1 in the dataset and the top-ranked investigation lead.

### Additional rule — Repeated privilege changes

`INC-96D25DB314` — `privilege_burst`

```text
4 privilege-related events for svc_backup across dc-01.corp.local within
1.3 minutes. Observed actions: group_member_added,
special_privileges_assigned.
```

- ATT&CK: `T1078` (Valid Accounts), `T1098` (Account Manipulation).
- Asset criticality: Critical (`dc-01`), which lifts its score.
- Severity High (75.0), confidence 85.0%, priority P2 High (82.55).

### Additional rule — Persistent C2 beacon activity

`INC-7F665BEFC0` — `persistent_network_activity`

```text
5 C2 beacon alerts from 10.20.4.11 to 91.219.236.14:443 within 6.0 minutes.
```

- ATT&CK: `T1071` (Application Layer Protocol).
- Tactics: Command and Control.
- Severity High (75.0), confidence 93.0%, priority P2 High (81.15).

## 3. Duplicate detection results

`09_duplicate_alerts.jsonl` contains a five-failure brute-force burst followed
by a success, with one failure line and one success line replayed a second time.

```text
events_processed:            8
unique_events:               6
duplicate_events_suppressed: 2
incident_count:              1
```

Two duplicate groups are reported:

| Fingerprint (truncated) | Action | Host | Copies | Sources |
| --- | --- | --- | --- | --- |
| `910224476d7f212c…` | `logon_failure` | `ws-fin-014.corp.local` | 2 | `windows_security` |
| `78bddeb4d0f88fc7…` | `logon_success` | `ws-fin-014.corp.local` | 2 | `windows_security` |

The surviving incident is `INC-33092EE4C2` with 6 events, identical to the
clean scenario. Duplicates are collapsed **before** correlation, so they cannot
inflate the evidence count or the frequency score. The same incident ID is
produced on repeated runs, and `--keep-duplicates` retains all 8 events for
audit/debugging.

## 4. Severity and confidence scoring

Priority formula:

```text
priority = 0.35 × severity
         + 0.30 × confidence
         + 0.20 × asset criticality
         + 0.15 × frequency
```

Every component is stored in the JSON report and rendered in the dashboard. For
`INC-307B1B67E9`:

| Component | Input | Weight | Points |
| --- | --- | --- | --- |
| Severity | 95.0 | 0.35 | 33.25 |
| Confidence | 99.0 | 0.30 | 29.70 |
| Asset criticality | 75.0 | 0.20 | 15.00 |
| Frequency | 80.0 | 0.15 | 12.00 |
| **Total** | | | **89.95** |

Confidence for the same incident:

| Component | Points |
| --- | --- |
| Rule strength | 86.0 |
| Evidence volume | 6.0 |
| Source diversity | 5.0 |
| Entity overlap | 5.0 |
| ATT&CK support | 5.0 |
| **Total** | **99.0** (capped) |

## 5. Test and lint results

```text
$ make test
65 passed
TOTAL coverage: 95%

$ make lint
All checks passed!
```

The suite includes scenario regression tests, duplicate suppression, scoring
transparency, entity linking, ATT&CK rollups, timeline ordering, JSON/HTML
report generation, HTML escaping, and CLI exit behavior. Coverage detail:

```text
correlation/engine.py      100%
correlation/models.py       99%
correlation/rules.py        95%
correlation/scoring.py      90%
reporting/json_report.py   100%
reporting/html.py           93%
```

## 6. Reports and dashboard

Generated artifacts (git-ignored, reproducible with `make evidence`):

| Artifact | Contents |
| --- | --- |
| `data/reports/incidents.json` | Full incident records, timelines, entities, ATT&CK, score components, confidence components, ingestion reports |
| `data/reports/incident_dashboard.html` | Self-contained dashboard with KPIs, incident cards, timelines, score tables, duplicate section, search/filter |
| `data/reports/duplicates.json` | Duplicate evidence + the surviving incident |
| `data/reports/duplicate_dashboard.html` | Dashboard rendering of the duplicate run |

Dashboard screenshot: [`docs/dashboard.png`](dashboard.png)

![SOC incident correlation dashboard](dashboard.png)

The dashboard shows the five ranked incidents, P1/P2 counts, duplicate
suppression evidence, per-incident timelines, ATT&CK techniques/tactics, and
the explainable score tables. It is a static file with no external asset or
network dependency, so it can be attached directly to a review.

## 7. What this demonstrates

- Duplicate alerts are detected by fingerprint and suppressed before
  correlation, with explicit evidence retained.
- Related alerts are grouped by shared entities **and** bounded time windows.
- Related events become one incident instead of isolated alerts.
- Incidents receive reproducible severity, confidence, and priority scores with
  component-level rationale.
- Failed-login-then-success, repeated hostile IP, and malware-then-beacon
  sequences are all detected.
- Each incident has a chronological timeline and ATT&CK technique/tactic
  mappings.
- Structured JSON reports and a shareable HTML dashboard are generated from the
  same evidence.

## Scope and limitations

- Correlation output is an investigation lead, not a confirmed compromise.
- Rules are intentionally conservative and can produce false positives and
  false negatives.
- Persistence, FastAPI, PostgreSQL, Docker, and an interactive server-backed
  dashboard remain future milestones.
