# Project 44: Threat Hunting Dashboard

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements a proactive **Threat Hunting Dashboard** for enterprise log analysis. It evaluates structured event datasets (JSON and CSV formats) against common attack techniques, detects multi-stage adversary tradecraft, reconstructs a chronological attack timeline, and visualizes findings through an interactive terminal interface and an HTML audit report.

---

## 📌 Project Overview

Threat hunting involves proactively and iteratively searching through networks and datasets to detect and isolate advanced threats that evade existing automated security solutions.

This project delivers an automated threat hunting platform that:
1. **Parses Multi-Format Telemetry**: Ingests authentication, endpoint process, and network connection logs in JSON and CSV formats.
2. **Detects Adversary Behaviors**:
   - **Brute Force & Credential Access**: Identifies repeated authentication failures, burst thresholds, and targeted user accounts.
   - **C2 Beaconing**: Discovers periodic outbound connection patterns with low timing jitter indicative of malware check-ins.
   - **Suspicious Process Execution**: Flags Living-off-the-Land Binaries (LOLBins) and suspicious executables (`certutil`, `whoami`, `vssadmin`, `powershell -enc`, `mimikatz`).
   - **Privilege Escalation**: Detects unauthorized administrator group additions, user elevation attempts, and privilege abuse.
3. **Reconstructs Incident Timelines**: Aggregates disparate log events into a unified, chronological attack timeline.
4. **Dual Reporting Formats**: Generates an interactive CLI dashboard powered by `rich` and an exportable, visual HTML threat report.
5. **Synthetic Log Generation**: Includes built-in capabilities to generate realistic sample security logs for testing and lab environments.

---

## 📂 Project Structure

```
Project_44_Threat_Hunting_Dashboard/
├── hunt_dashboard.py     # Core threat hunting engine, terminal UI & HTML reporter
├── sample_logs.json      # Sample security event dataset for simulation
├── hunt_report.html      # Exported HTML detection and timeline report
└── README.md             # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `pandas`
- `rich`
- `colorama`

### Installation

```bash
# Ubuntu / Debian / WSL
pip3 install pandas rich colorama --break-system-packages

# Windows / Virtual Environment
pip install pandas rich colorama
```

---

## 🚀 Usage

### 1. Run Threat Hunt on Sample Logs
```bash
python3 hunt_dashboard.py --data sample_logs.json
```

### 2. Interactive Terminal Dashboard
Display formatted tables, severity metrics, and event timelines in real-time in your console:
```bash
python3 hunt_dashboard.py --data sample_logs.json --dashboard
```

### 3. Custom Output File
Export results to a custom HTML report path:
```bash
python3 hunt_dashboard.py --data sample_logs.json --output custom_hunt_report.html
```

### 4. Generate New Sample Data
Create a fresh synthetic dataset for testing:
```bash
python3 hunt_dashboard.py --generate-sample
```

---

## 🛡️ Defenses & Threat Hunting Best Practices

1. **Centralized Log Management**: Collect and correlate telemetry across endpoints (Sysmon, Windows Event Logs, Linux Auditd) and network boundaries into a centralized SIEM/data lake.
2. **Behavioral Baselines**: Establish behavioral baselines for administrative activity to minimize false positives during threat hunts.
3. **Monitor Living-off-the-Land (LOLBins)**: Monitor legitimate administrative tools (`powershell.exe`, `certutil.exe`, `wmic.exe`, `vssadmin.exe`) for unusual arguments, parent-child process anomalies, and unquoted service paths.
4. **Detect Low-and-Slow C2**: Threat hunters must look beyond basic frequency analysis by evaluating connection intervals, jitter distributions, and session duration to uncover encrypted C2 channels.
5. **Protect Log Integrity**: Enforce tamper-proof, append-only log forwarders and alert immediately on event log clearing attempts (e.g., Event ID 1102).

---

## ⚠️ Ethical Notice

This tool is created strictly for **educational, defensive research, and threat hunting laboratory purposes**. Always ensure you have explicit written authorization before analyzing security logs and telemetry from systems you do not own.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
