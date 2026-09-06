# Project 46: Phishing Campaign Detector

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements an automated **Phishing Campaign Detector & Email Triage Engine**. It parses standard RFC 822 email files (`.eml`), inspects authentication headers (SPF, DKIM, DMARC), analyzes sender domains for typosquatting, extracts and evaluates suspicious URLs, flags dangerous attachments, scores social engineering urgency patterns, and exports an interactive HTML triage report.

---

## 📌 Project Overview

Email remains the primary initial access vector for advanced threat actors and credential theft campaigns. Automated analysis of suspicious messages reduces analyst fatigue and enables swift incident containment.

This tool streamlines defensive email analysis by:
1. **Parsing RFC 822 Headers**: Extracts essential metadata including `From`, `To`, `Subject`, `Date`, `Return-Path`, and `Received` routing headers.
2. **Email Authentication Validation**: Verifies SPF, DKIM, and DMARC alignment and authentication pass/fail records.
3. **Domain & Brand Typosquatting Detection**: Evaluates sender domains against popular impersonated targets (e.g., PayPal, Microsoft, Google, Amazon, Banking institutions) and flags suspicious top-level domains (TLDs like `.tk`, `.ml`, `.xyz`, `.top`).
4. **Malicious URL Analysis**: Discovers links embedded in text and HTML bodies, identifying bare IP links, suspicious redirect paths, and URL shortening services.
5. **Dangerous Attachment Inspection**: Flags high-risk file formats, including executables (`.exe`, `.scr`, `.bat`), scripts (`.js`, `.vbs`, `.ps1`), and macro-enabled Office files (`.docm`, `.xlsm`).
6. **Social Engineering Urgency Heuristics**: Analyzes message content for pressure-inducing keywords such as "account suspended", "verify your identity", "action required", and "immediate payment".
7. **Phishing Scoring Engine**: Computes a standardized risk score (0 to 100) and classifies threats into Low, Medium, High, and Critical severity.
8. **Automated Triage Reporting**: Produces an interactive HTML audit report complete with threat metrics, breakdown tables, and detailed email inspection logs.

---

## 📂 Project Structure

```
Project_46_Phishing_Campaign_Detector/
├── phishing_detector.py         # Core email parser, heuristic analysis & HTML report engine
├── sample_emails/               # Sample email dataset for testing & triage
│   ├── legitimate_paypal.eml    # Benign sample email
│   ├── phishing_amazon.eml      # Amazon-themed credential phishing sample
│   └── phishing_paypal.eml      # PayPal-themed account suspension phishing sample
├── phishing_report.html         # Generated HTML triage report
└── README.md                    # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `email-validator`
- `requests`
- `colorama`

### Installation

```bash
# Ubuntu / Debian / WSL
pip3 install email-validator requests colorama --break-system-packages

# Windows / Virtual Environment
pip install email-validator requests colorama
```

---

## 🚀 Usage

### 1. Analyze a Single Email
Scan an individual `.eml` file:
```bash
python3 phishing_detector.py --file sample_emails/phishing_paypal.eml
```

### 2. Batch Scan an Entire Directory
Analyze all `.eml` files in a mailbox dump or suspicious email folder:
```bash
python3 phishing_detector.py --dir sample_emails/
```

### 3. Custom Output Report
Specify a custom destination for the generated triage report:
```bash
python3 phishing_detector.py --dir sample_emails/ --output custom_phishing_report.html
```

### 4. Generate Sample Test Emails
Generate fresh test emails (both benign and malicious samples):
```bash
python3 phishing_detector.py --generate-samples
```

---

## 🛡️ Defenses & Anti-Phishing Countermeasures

1. **Enforce Strict Email Authentication**: Deploy SPF, DKIM, and a strict DMARC policy (`p=reject` or `p=quarantine`) with alignment to prevent direct domain spoofing.
2. **Mailbox Gateway Filtering & Sandboxing**: Implement Secure Email Gateways (SEG) with real-time URL rewriting, recursive link detonation, and automated attachment sandboxing.
3. **Phishing-Resistant MFA**: Implement FIDO2/WebAuthn hardware security keys to prevent session compromise even if credentials are submitted to a phishing landing page.
4. **Endpoint Attachment Controls**: Block execution of dangerous scripting engines (e.g., Windows Script Host for `.vbs`/`.js`) and restrict execution of Office VBA macros from internet-downloaded files.
5. **Continuous User Awareness & Reporting**: Provide one-click email reporting buttons in email clients (e.g., Outlook / Gmail) to accelerate SOC incident notification.

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and email security training purposes**. Do not conduct unauthorized email campaigns or inspect private correspondence without explicit permission.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
