# Project 42: Web Cache Poisoning Scanner

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements a **Web Cache Poisoning Scanner** to analyze web application caching mechanisms, detect potential unkeyed header vulnerabilities, and generate HTML audit reports for defensive security research.

---

## 📌 Project Overview

Web cache poisoning occurs when an attacker manipulates unkeyed inputs (such as HTTP request headers) to induce a cache server to store a harmful or modified HTTP response and serve it to other users.

This tool helps security researchers and system administrators evaluate cache server behavior by:
1. Inspecting HTTP baseline responses and cache control headers.
2. Testing common unkeyed headers (e.g., `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`).
3. Identifying unkeyed inputs affecting response content or status.
4. Exporting findings into a visual HTML summary report.

---

## 📂 Project Structure

```
Project_42_Web_Cache_Poisoning_Scanner/
├── cache_poison_scanner.py   # Core scanner implementation & HTML report generator
├── cache_report.html         # Generated HTML report output
└── README.md                 # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `requests`
- `colorama`
- `beautifulsoup4`

### Installation

```bash
# Ubuntu / WSL
pip3 install requests colorama beautifulsoup4 --break-system-packages

# Windows
pip install requests colorama beautifulsoup4
```

---

## 🚀 Usage

### Basic Scan
```bash
python3 cache_poison_scanner.py --url https://example.com
```

### Advanced Scan Options
```bash
# With custom headers (JSON format)
python3 cache_poison_scanner.py --url https://example.com --headers '{"X-Custom": "test"}'

# With request delay (to prevent rate limiting)
python3 cache_poison_scanner.py --url https://example.com --delay 2

# Specifying custom output report path
python3 cache_poison_scanner.py --url https://example.com --output custom_report.html
```

---

## 🛡️ Defensive Countermeasures

To mitigate Web Cache Poisoning vulnerabilities:
1. **Cache Key Normalization**: Ensure all headers affecting application output are included in the cache key.
2. **Disable Unnecessary Headers**: Strip or ignore untrusted client headers (e.g., `X-Forwarded-Host`, `X-Original-URL`) at the reverse proxy level.
3. **Partition Caches**: Separate cache stores based on specific user-agent or protocol requirements where appropriate.
4. **Strict Cache Control**: Use `Cache-Control: private, no-store, no-cache` for sensitive endpoints.
5. **Content Security Policy (CSP)**: Enforce strong CSP policies to restrict execution of unexpected external resources.

---

## ⚠️ Ethical Notice

This tool is created strictly for **educational and defensive research purposes**. Always obtain explicit written authorization before scanning target endpoints or systems you do not own.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
