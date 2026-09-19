# Project 49: Network Baselining Tool

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements an automated **Network Traffic Baselining & Anomaly Detection Tool**. It captures and analyzes known-good network communication baselines, builds multi-dimensional behavioral profiles (protocols, destination ports, IP communications, connection rates, packet volumes), evaluates current network streams to detect anomalies, and produces interactive HTML security audit reports.

---

## 📌 Project Overview

Network baselining establishes an empirical model of normal operational traffic within an infrastructure. In modern enterprise environments, advanced threat actors often blend into standard protocol flows or exfiltrate data slowly. Statistical and behavioral baselining allows security teams to detect unauthorized protocols, rogue internal hosts, C2 callbacks, and unexpected data transfers.

This tool automates network baselining and anomaly analysis by:
1. **Behavioral Profile Construction**: Evaluates known-good network logs to establish baseline frequencies for protocols, source IPs, destination IPs, destination ports, connection volumes, and aggregate byte counts.
2. **Multi-Vector Anomaly Detection**:
   - **New & Unauthorized Protocols**: Detects protocols appearing in current traffic that were never present in baseline profiles (e.g., unexpected UDP/ICMP tunnels or unapproved peer-to-peer protocols).
   - **Unusual Destination Ports**: Flags traffic directed toward rare or unauthorized destination ports (e.g., C2 infrastructure, non-standard HTTP/HTTPS ports, or high dynamic ports).
   - **New Source & Destination Endpoints**: Identifies newly observed internal hosts and outbound connections to unbaselined external IP addresses.
   - **Traffic Volume & Packet Spikes**: Detects abnormal volumetric surges in byte transmission, packet frequency, or connection rates indicative of data exfiltration, port scanning, or denial-of-service attempts.
3. **Dual Telemetry Formats**: Ingests network flow telemetry in both JSON and CSV formats.
4. **Attack Timeline Reconstruction**: Chronologically maps detected anomalies with severity classifications (Critical, High, Medium, Low).
5. **Interactive HTML Audit Reporting**: Produces an exportable, visual HTML report (`baseline_report.html` / `report.html`) complete with summary KPI cards, comparative tables, and defensive hardening recommendations.
6. **Synthetic Dataset Generation**: Includes a `--generate-samples` flag that creates realistic baseline and anomalous network traffic datasets for offline experimentation.

---

## 📂 Project Structure

```
Project_49_Network_Baselining_Tool/
├── network_baseliner.py     # Core traffic baseliner, anomaly engine & HTML reporter
├── sample_traffic_data/     # Baseline & current network traffic datasets
│   ├── baseline.csv         # Normal baseline network traffic (CSV)
│   ├── baseline.json        # Normal baseline network traffic (JSON)
│   ├── current.csv          # Telemetry with injected anomalies (CSV)
│   └── current.json         # Telemetry with injected anomalies (JSON)
├── report.html              # Sample generated HTML anomaly and baseline report
└── README.md                # Project documentation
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

### 1. Analyze Traffic Using JSON Telemetry
```bash
python3 network_baseliner.py --baseline sample_traffic_data/baseline.json --current sample_traffic_data/current.json
```

### 2. Analyze Traffic Using CSV Telemetry
```bash
python3 network_baseliner.py --baseline sample_traffic_data/baseline.csv --current sample_traffic_data/current.csv
```

### 3. Custom HTML Report Output
```bash
python3 network_baseliner.py --baseline sample_traffic_data/baseline.json --current sample_traffic_data/current.json --output custom_baseline_report.html
```

### 4. Verbose Analysis Mode
```bash
python3 network_baseliner.py --baseline sample_traffic_data/baseline.json --current sample_traffic_data/current.json --verbose
```

### 5. Generate Fresh Sample Datasets
Generate fresh synthetic baseline and current traffic files:
```bash
python3 network_baseliner.py --generate-samples
```

---

## 🛡️ Network Defense & Baselining Best Practices

1. **Periodic Baseline Recalibration**: Update network baselines on a scheduled basis (weekly or monthly) to account for legitimate infrastructure expansion and software deployments.
2. **Network Segmentation & Micro-Segmentation**: Segment critical assets into isolated VLANs or zero-trust zones so that unexpected lateral network flows are immediately apparent.
3. **Internal East-West Traffic Monitoring**: Deploy internal network sensors (NDR/Zeek/Suricata) to monitor east-west communications between internal servers, where attackers perform lateral movement.
4. **Correlate with Threat Intelligence**: Cross-reference newly detected destination IPs and domains against reputable threat intelligence feeds to immediately flag known adversary infrastructure.
5. **Egress Boundary Filtering**: Restrict outbound connections from internal subnets to strictly approved proxy destinations, dropping all direct unauthenticated outbound connections.

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and network security laboratory purposes**. Always obtain explicit written authorization before capturing or analyzing network traffic from networks or systems you do not own.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
