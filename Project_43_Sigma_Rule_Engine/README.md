# Project 43: SIEM Detection Rules — Sigma Rule Engine

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements a defensive **Sigma Rule Engine** for SIEM detection engineering. It parses standardized Sigma rules written in YAML, evaluates them against structured system and event logs, and produces security alerts mapped to MITRE ATT&CK tactics and techniques.

---

## 📌 Project Overview

Sigma is an open, vendor-agnostic signature format for describing relevant log events. This project provides a engine to:

1. **Load YAML Detection Rules**: Parse detection logic, selection criteria, MITRE ATT&CK tags, and severity levels.
2. **Evaluate Log Streams**: Analyze Windows Event Logs, PowerShell script block logs, and security events.
3. **Trigger Security Alerts**: Identify potential brute force attempts, suspicious PowerShell flags, and process memory access attempts.
4. **Generate HTML Reports**: Export audit reports complete with severity metrics and MITRE ATT&CK mapping for SOC analysts.

---

## 📂 Project Structure

```
Project_43_Sigma_Rule_Engine/
├── sigma_engine.py       # Core Sigma rule engine parser & report generator
├── rules/                # YAML-formatted detection rules
│   ├── failed_logins.yml     # Detects brute-force / failed login events (EventID 4625)
│   ├── powershell_abuse.yml  # Detects obfuscated/suspicious PowerShell commands (EventID 4104)
│   └── lsass_access.yml      # Detects potential LSASS process access (EventID 4656)
├── logs/                 # Log datasets
│   └── sample_logs.txt       # Sample security log entries for testing
├── report.html           # Generated HTML detection report
└── README.md             # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `pyyaml`
- `colorama`

### Installation

```bash
# Ubuntu / WSL
pip3 install pyyaml colorama --break-system-packages

# Windows
pip install pyyaml colorama
```

---

## 🚀 Usage

### Run Detection Engine
```bash
python3 sigma_engine.py --rules rules/ --logs logs/sample_logs.txt
```

### Advanced Command Options
```bash
# Specify custom report path
python3 sigma_engine.py --rules rules/ --logs logs/sample_logs.txt --output custom_report.html

# Enable verbose log parsing output
python3 sigma_engine.py --rules rules/ --logs logs/sample_logs.txt --verbose
```

---

## 🛡️ Defenses & Detection Engineering Best Practices

1. **Centralized Log Collection**: Forward security logs (Windows Event Logs, Sysmon, Auditd) to a central SIEM.
2. **Rule Maintenance & Tuning**: Continuously update detection rules to reduce false positives and cover emerging MITRE ATT&CK techniques.
3. **Log Integrity & Tamper Protection**: Protect log storage using append-only configurations and restricted permissions.
4. **Script Block Logging**: Enable PowerShell Script Block Logging (Event ID 4104) and Module Logging to detect obfuscated commands.

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and SIEM laboratory purposes**. Always ensure you have proper authorization before inspecting log sources.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
