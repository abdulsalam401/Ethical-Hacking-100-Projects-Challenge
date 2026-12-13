# ProcGuard — Endpoint Process Behavior Analyzer (Project #55)

A Python-based endpoint detection and process-tree analysis platform for SOC analysts. `procguard` ingests Windows Sysmon Event ID 1 and Linux `auditd` process creation telemetry, reconstructs parent-child process trees across hosts, builds clean per-host behavioral baselines, evaluates nine MITRE ATT&CK-mapped behavioral detectors with layered false-positive controls, and outputs Markdown triage reports, `alerts.json`, and an interactive HTML SOC dashboard featuring visual process trees.

---

## Detection Capabilities

| Detector | What It Identifies | Weight | MITRE ATT&CK |
|---|---|---:|---|
| `suspicious_parent_child` | Office/browser apps spawning shells or novel host parent-child edges | 30 | `T1059`, `T1204.002` |
| `powershell_abuse` | Encoded commands (with safe Base64 UTF-16LE/UTF-8 preview), hidden windows, `IEX`/download cradles | 35 | `T1059.001`, `T1027` |
| `script_interpreter_abuse` | Suspicious `python3`, `bash`, `sh`, `wscript.exe` inline shells, reverse shells, temp scripts | 25 | `T1059.004`, `T1059.006` |
| `lolbin_abuse` | Living-off-the-land abuse (`certutil`, `mshta`, `rundll32`, `regsvr32`, `bitsadmin`, `wmic`, `curl`, `wget`) | 30 | `T1218`, `T1105` |
| `unusual_location` | Execution from `/tmp/`, `/var/tmp/`, `/dev/shm/`, `\Temp\`, `\Users\Public\`, `\ProgramData\` | 20 | `T1204`, `T1036` |
| `suspicious_process_chain` | Multi-stage lineage chains (`winword.exe -> powershell.exe -> whoami.exe`, `nginx -> bash -> python3`) | 35 | `T1059`, `T1082` |
| `persistence_execution` | Scheduled tasks, Registry Run keys, `sc.exe`, `crontab`, `/etc/cron`, startup locations | 30 | `T1547.001`, `T1053.005` |
| `privilege_escalation` | High/System/Root execution from temp dirs, SUID `chmod`, `pkexec`, UAC bypass, LSASS dumping | 35 | `T1548`, `T1003` |
| `masquerading` | System binary names (`svchost.exe`, `lsass.exe`, `sshd`) outside standard paths or double extensions | 40 | `T1036.005` |

---

## Supported Telemetry Sources

- **Windows Sysmon Event ID 1** (`sysmon_e1`, JSON/JSONL)
- **Linux `auditd`** (`linux_auditd`, structured JSON/JSONL or raw `type=SYSCALL`/`EXECVE`/`CWD` logs)
- **Generic Process Telemetry** (`json_generic`, JSON/JSONL)

---

## Quick Start

```bash
cd Project_55_Endpoint_Process_Behavior_Analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Generate deterministic synthetic datasets (baseline, attack, benign)
python scripts/make_datasets.py

# 2. Ingest baseline telemetry and learn per-host behavioral profiles
procguard ingest data/samples/baseline.jsonl
procguard baseline

# 3. Ingest evaluation logs, inspect process trees, and run detection
procguard ingest data/samples/attack.jsonl data/samples/benign.jsonl
procguard tree --host ws-fin-01
procguard analyze
```

Or run the complete pipeline via `Makefile`:
```bash
make demo
```

### Generated Investigation Artifacts (`data/alerts/`)
- `<severity>-<id>.md` — Per-alert Markdown triage report with root initiator, lineage, reconstructed ASCII process tree, decoded command evidence, and containment checklist
- `alerts.json` — Machine-readable JSON alert feed with embedded `process_tree` objects
- `procguard_dashboard.html` — Standalone SOC dashboard with KPI summary, ATT&CK technique pills, severity filtering, and expandable process trees

---

## Testing & Linting

```bash
pytest --cov=procguard --cov-report=term-missing
ruff check src tests
```
