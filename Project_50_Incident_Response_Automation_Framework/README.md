# Project 50: Incident Response Automation Framework

<p align="center">
  <img src="https://img.shields.io/badge/Milestone-50%20%2F%20100%20Projects-gold?style=for-the-badge&logo=target" alt="Milestone 50" />
</p>

Part of the **Ethical Hacking 100 Projects Challenge**, Project 50 celebrates the halfway milestone with an enterprise-grade **Incident Response (IR) Automation Framework**. Designed for live-system triaging and digital forensics, it automatically collects volatile and non-volatile evidence across host systems, enforces strict forensic integrity via SHA-256 chain of custody hashing, cross-checks indicators of compromise (IOCs), and compiles an executive HTML triage report.

---

## 📌 Project Overview

During an active security breach or malware intrusion, rapid and forensically sound evidence collection is paramount. Manual triage often leads to evidence spoliation, missed artifacts, and delayed containment. 

This automated Incident Response framework provides swift, reproducible live triage by:
1. **Automating Multi-Category Forensic Acquisition**:
   - **Running Processes**: Captures process trees, PIDs, executables, and command lines while scanning for adversary tools (`mimikatz`, `nc`, `ncat`, `socat`, `meterpreter`, `cobaltstrike`, `beacon`, `sliver`, `xmrig`, `nmap`, `sqlmap`).
   - **Active Network Sockets & Connections**: Gathers open listening sockets, established TCP/UDP connections, and active foreign endpoints, cross-checking against known suspicious/C2 ports (4444, 5555, 6666, 1337, 31337, 9050, etc.).
   - **User Accounts & Privileges**: Audits local accounts, administrative/sudoer group memberships, and user privilege configurations.
   - **Persistence Mechanisms & Scheduled Tasks**: Enumerates cron jobs, systemd timers/services, scheduled tasks, and autostart entries across user profiles.
   - **Filesystem Artifacts**: Discovers recently modified files in sensitive operating system directories (`/tmp`, `/etc`, `/var/tmp`, user directories).
   - **Login & Authentication History**: Collects login records (`wtmp`, `utmp`, `btmp`, `lastlog`) to identify unauthorized access sessions and brute-force timelines.
   - **Host & System Telemetry**: Records OS versions, kernel releases, environment variables, mounted filesystems, and network interface details.
2. **Forensic Integrity & Chain of Custody**:
   - Creates a master forensic `manifest.json` cataloging every harvested artifact, collection start/end timestamps, and host telemetry.
   - Generates SHA-256 cryptographic hashes for every harvested artifact file and records a root `manifest.sha256` verification digest to ensure non-repudiation in legal and investigative proceedings.
3. **Automated Indicator of Compromise (IOC) Analysis**:
   - Evaluates collected evidence against known offensive tool signatures, reverse shell patterns, mining pools, and abnormal socket states.
   - Assigns severity ratings (Critical, High, Medium, Low) to each identified threat indicator.
4. **Executive HTML Incident Report**:
   - Produces a comprehensive, interactive HTML report (`ir_report.html`) complete with executive KPI summaries, categorized findings, artifact tables, and immediate containment recommendations.

---

## 📂 Project Structure

```
Project_50_Incident_Response_Automation_Framework/
├── ir_framework.py          # Core IR framework, evidence collector & report generator
├── evidence/                # Timestamped digital evidence repositories
│   └── evidence_YYYYMMDD_HHMMSS/
│       ├── files/           # Harvested filesystem artifacts & recent file records
│       ├── iocs/            # Extracted indicators of compromise (IOCs)
│       ├── login/           # Login records and session audit logs
│       ├── network/         # Active sockets, routes, and connections
│       ├── processes/       # Running process lists and parent-child trees
│       ├── system/          # System configuration, mounts, and kernel telemetry
│       ├── tasks/           # Scheduled tasks, crontabs, and persistence items
│       ├── users/           # User accounts, group memberships, and privileges
│       ├── manifest.json    # Forensics manifest with SHA-256 digests
│       ├── manifest.sha256  # Chain of custody root hash verification
│       └── ir_report.html   # Generated HTML incident response triage report
└── README.md                # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `colorama`
- Linux (`sudo` recommended for full artifact collection) or Windows

### Installation

```bash
# Ubuntu / Debian / WSL
pip3 install colorama --break-system-packages

# Windows / Virtual Environment
pip install colorama
```

---

## 🚀 Usage

### 1. Perform Full Live Evidence Collection (Linux / Root Recommended)
```bash
sudo python3 ir_framework.py --collect
```

> 💡 **Note**: Running without root privileges will still collect user-level telemetry, but administrative access is necessary to collect privileged process memory, systemd configurations, and system-wide login logs.

### 2. Specify Custom Evidence Directory
```bash
sudo python3 ir_framework.py --collect --output-dir /cases/incident_001/evidence
```

### 3. Verbose Execution
Display real-time artifact collection commands and hashing logs:
```bash
sudo python3 ir_framework.py --collect --verbose
```

---

## 🛡️ Incident Response Best Practices & Forensic Principles

1. **Order of Volatility (RFC 3227)**: Collect the most volatile data first (memory, active network sockets, running processes) before touching persistent storage (disk artifacts, static logs).
2. **Maintain Strict Chain of Custody**: Never modify original artifacts on disk; calculate cryptographic hashes (SHA-256) immediately upon acquisition to prove evidence has not been tampered with.
3. **Network Isolation**: When containment is required, isolate the compromised host from the production network (e.g., via host-based firewall rules or network switch quarantine) while preserving remote access for live forensics if feasible.
4. **Volatile Memory Preservation**: Capture live volatile RAM using memory acquisition tools (e.g., LiME or WinPmem) before rebooting or powering down compromised endpoints.
5. **Post-Incident Remediation**: Revoke compromised credentials, wipe and rebuild compromised systems from verified golden images, and harden configurations using lessons learned.

---

## ⚠️ Ethical & Legal Notice

This project is created strictly for **educational, defensive research, and authorized digital forensics laboratory investigations**. Never execute incident response scripts or collect system evidence on unauthorized systems without explicit permission.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
