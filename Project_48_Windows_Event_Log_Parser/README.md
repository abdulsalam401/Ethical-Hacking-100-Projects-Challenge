# Project 48: Windows Event Log Parser

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements a specialized **Windows Security Event Log Parser & Detection Engine**. It parses Windows event streams in both JSON and CSV formats, evaluates critical Windows Event IDs, uncovers brute-force authentications, detects living-off-the-land process executions, identifies privilege escalation attempts, and generates interactive HTML forensic reports.

---

## 📌 Project Overview

Windows Event Logs provide vital endpoint telemetry for enterprise digital forensics and incident response (DFIR). Attackers frequently leverage native administrative tools and compromised accounts during post-exploitation, making targeted event log parsing indispensable for blue teams and SOC analysts.

This tool provides automated Windows log analysis by:
1. **Multi-Format Log Ingestion**: Parses structured Windows security logs in both JSON and CSV formats, handling single files or directory batches.
2. **Brute-Force & Credential Access Detection**:
   - **Event ID 4625 (Failed Logon)**: Tracks rapid authentication failure bursts, targeted usernames, and logon types (Interactive, Network, RDP) to uncover brute-force attacks.
   - **Event ID 4624 (Successful Logon)**: Analyzes successful logon sessions to detect anomalous or off-hours authentications.
3. **Suspicious Process Creation (Event ID 4688)**: Monitors process spawns to flag Living-off-the-Land Binaries (LOLBins), command-line evasion, and adversary tools (`mimikatz`, `powershell -enc`, `wmic`, `certutil`, `whoami`, `net user`, `net localgroup`, `psexec`, `rundll32`, `regsvr32`, `mshta`).
4. **Privilege Escalation Detection (Event ID 4672)**: Identifies accounts assigned special privileges or elevated tokens (`SeDebugPrivilege`, `SeTcbPrivilege`, `SeBackupPrivilege`).
5. **Account & Group Modification Auditing**: Flags unauthorized user creations (Event ID 4720), deletions (Event ID 4726), and additions to sensitive local or domain groups (Event IDs 4728, 4732).
6. **Incident Timeline Reconstruction**: Aggregates disparate log entries into an ordered, chronological attack timeline.
7. **HTML Forensic Reporting**: Exports clean, visual HTML reports (`windows_events_report.html`) complete with severity metrics, Event ID distribution statistics, and actionable defensive recommendations.
8. **Synthetic Event Generator**: Generates realistic sample datasets (`--generate-samples`) in both JSON and CSV formats for testing and training without requiring live production event logs.

---

## 📂 Project Structure

```
Project_48_Windows_Event_Log_Parser/
├── windows_event_parser.py     # Core log parser, correlation engine & HTML report generator
├── sample_windows_events/      # Sample Windows event datasets
│   ├── windows_events.json     # JSON-formatted Windows security events
│   └── windows_events.csv      # CSV-formatted Windows security events
├── windows_events_report.html  # Generated HTML analysis report
└── README.md                   # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `colorama`

### Installation

```bash
# Ubuntu / Debian / WSL
pip3 install colorama --break-system-packages

# Windows / Virtual Environment
pip install colorama
```

---

## 🚀 Usage

### 1. Analyze Windows Event Logs (JSON Format)
```bash
python3 windows_event_parser.py --file sample_windows_events/windows_events.json
```

### 2. Analyze Windows Event Logs (CSV Format)
```bash
python3 windows_event_parser.py --file sample_windows_events/windows_events.csv
```

### 3. Analyze a Directory of Log Files
```bash
python3 windows_event_parser.py --dir sample_windows_events/
```

### 4. Custom Report Output Path
```bash
python3 windows_event_parser.py --file sample_windows_events/windows_events.json --output custom_windows_report.html
```

### 5. Generate Fresh Sample Logs
Generate fresh synthetic JSON and CSV Windows event datasets:
```bash
python3 windows_event_parser.py --generate-samples
```

---

## 🛡️ Windows Defensive Security & Auditing Best Practices

1. **Enable Advanced Audit Policy Configuration**: Configure granular auditing for Process Creation (including command-line argument logging via Group Policy), Account Management, and Logon Events.
2. **Forward Logs to Central SIEM**: Forward Windows Event Forwarding (WEF) or Sysmon events to a centralized SIEM to prevent attackers from clearing local event logs (Event ID 1102).
3. **Deploy Sysmon for Deep Visibility**: Complement standard Security Event Logs with Microsoft Sysmon for enhanced network connections (Event ID 3), process injection (Event ID 8), and file creation time tampering (Event ID 2).
4. **Implement Tiered Administrative Access**: Enforce Microsoft Privileged Access Workstation (PAW) principles to prevent Tier-0 credentials (Domain Admins) from caching on lower-tier workstations.
5. **Enable Script Block Logging**: Enable PowerShell Script Block Logging (Event ID 4104) and Transcription to detect obfuscated memory-only payloads.

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and digital forensics laboratory purposes**. Ensure you have proper authorization before inspecting Windows Event Logs from systems you do not own.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
