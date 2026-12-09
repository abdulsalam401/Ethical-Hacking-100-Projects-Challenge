# Sample SOC datasets

Each file is JSONL. Every line is an envelope so source provenance survives
normalization:

```json
{"source": "windows_security", "record": { ...vendor fields... }}
```

The ingestion pipeline accepts either envelopes or bare records. Bare records
need a `--source` override on the CLI.

## Ingestion expectations

| File | Scenario | Expected result |
| --- | --- | --- |
| `01_failed_then_success.jsonl` | Five failed logons followed by a successful logon for the same user/host/IP | 6 accepted, 0 quarantined |
| `02_repeated_hostile_ip.jsonl` | One external IP scanning several internal hosts, ending in an authentication failure | 5 accepted, 0 quarantined |
| `03_malware_then_beacon.jsonl` | EDR malware detection, process creation, and repeated outbound connections from the same host/process | 5 accepted, 0 quarantined |
| `04_privilege_chain.jsonl` | Repeated privilege assignment and group-membership events for one service account on a domain controller | 4 accepted, 0 quarantined |
| `05_persistent_activity.jsonl` | Repeated C2 beacon alerts from one internal host to one external IP | 5 accepted, 0 quarantined |
| `06_benign_noise.jsonl` | Normal logon, logoff, DNS, process creation, and VPN activity | 5 accepted, 0 quarantined |
| `07_malformed.jsonl` | One valid event plus malformed timestamps, unknown EventIDs, missing hosts, unknown sources, invalid IPs, and invalid JSON | 1 accepted, 6 quarantined, CLI exit code 2 |
| `08_siem_export.jsonl` | Flattened SIEM records with explicit categories, actions, and ATT&CK technique IDs | 2 accepted, 0 quarantined |
| `09_duplicate_alerts.jsonl` | A brute-force-then-success sequence where one failure line and one success line are replayed | 8 processed, 6 unique, 2 duplicates suppressed |

## Correlation expectations

Run `make evidence` (or `correngine correlate` on the files directly) to
produce incidents.

| File / set | Expected correlation result |
| --- | --- |
| `01_failed_then_success.jsonl` | `brute_force_then_success`, 6 events, High, P2 High |
| `02_repeated_hostile_ip.jsonl` | `repeated_hostile_ip`, 5 events across 4 hosts, High, P2 High |
| `03_malware_then_beacon.jsonl` | `malware_then_beacon`, 5 events, Critical, P1 Critical |
| `04_privilege_chain.jsonl` | `privilege_burst`, 4 events, High, P2 High |
| `05_persistent_activity.jsonl` | `persistent_network_activity`, 5 events, High, P2 High |
| `06_benign_noise.jsonl` | 0 incidents |
| `08_siem_export.jsonl` | 0 incidents (context-only records) |
| `01–06 + 08` combined | 32 events, 5 incidents, 0 duplicates |
| `09_duplicate_alerts.jsonl` | 8 processed, 6 unique, 2 duplicates suppressed, 1 incident (`INC-33092EE4C2`, 6 events) |

Exact incident IDs and scores are recorded in
[`../../docs/CORRELATION_RESULTS.md`](../../docs/CORRELATION_RESULTS.md).

These files contain synthetic indicators and private-use or documentation IP
address ranges only. They are safe to use in a lab.
