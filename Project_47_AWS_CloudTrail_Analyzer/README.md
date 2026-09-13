# Project 47: AWS CloudTrail Analyzer

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements an automated **AWS CloudTrail Log Analyzer and Cloud Detection Engine**. It parses CloudTrail event streams (JSON and JSONL formats), audits IAM activity against security baselines, flags privilege escalation attempts, monitors root credential usage, discovers public S3 bucket exposure, and exports interactive HTML threat reports complete with timeline reconstruction and cloud defense recommendations.

---

## 📌 Project Overview

AWS CloudTrail records API calls and account activity across your AWS infrastructure. As organizations migrate workloads to cloud environments, threat actors target IAM roles, misconfigured storage, and management credentials. Proactive detection engineering on CloudTrail logs is critical for cloud threat detection and incident response.

This tool automates cloud security analysis by:
1. **Multi-Format Log Ingestion**: Ingests single CloudTrail log files or entire log directories containing `.json` or `.jsonl` audit records.
2. **IAM Privilege Escalation Detection**: Flags dangerous policy attachments (`AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`), unauthorized user creation (`CreateUser`, `CreateAccessKey`), and suspicious role assumptions (`sts:AssumeRole`).
3. **Root Account Activity Monitoring**: Immediately alerts on any API actions initiated by root AWS credentials (`userIdentity.type == "Root"`), which should remain locked and reserved for emergency break-glass operations.
4. **Suspicious & High-Impact API Auditing**: Detects unauthorized launching of expensive GPU/compute instances (`RunInstances`), network boundary modifications (`AuthorizeSecurityGroupIngress` with `0.0.0.0/0`), and defense evasion attempts such as logging deactivation (`StopLogging`, `DeleteTrail`).
5. **S3 Public Exposure Detection**: Identifies risky S3 bucket policy changes (`PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock`) that expose private data to the public internet.
6. **Brute Force & Reconnaissance Tracking**: Aggregates failed API attempts (`AccessDenied`, `UnauthorizedOperation`) to identify credential stuffing, API fuzzing, and discovery tradecraft.
7. **Incident Timeline Reconstruction**: Chronologically maps attacker actions across AWS services to provide clear visibility into multi-stage cloud intrusions.
8. **HTML Audit Reporting**: Exports interactive, responsive HTML reports (`cloudtrail_report.html`) complete with severity metrics, breakdown tables, and AWS Well-Architected remediation guidance.
9. **Synthetic Log Generation**: Includes built-in capabilities to generate realistic CloudTrail datasets (`--generate-samples`) for offline validation and training.

---

## 📂 Project Structure

```
Project_47_AWS_CloudTrail_Analyzer/
├── cloudtrail_analyzer.py      # Core parser, detection engine & HTML report generator
├── sample_cloudtrail_logs/     # Sample CloudTrail logs for testing
│   └── cloudtrail_sample.json  # Synthetic CloudTrail event dataset
├── cloudtrail_report.html      # Generated HTML analysis report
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

### 1. Analyze a Single CloudTrail Log File
```bash
python3 cloudtrail_analyzer.py --file sample_cloudtrail_logs/cloudtrail_sample.json
```

### 2. Analyze an Entire Directory of CloudTrail Logs
```bash
python3 cloudtrail_analyzer.py --dir sample_cloudtrail_logs/
```

### 3. Custom Report Output Path
```bash
python3 cloudtrail_analyzer.py --file sample_cloudtrail_logs/cloudtrail_sample.json --output custom_cloudtrail_report.html
```

### 4. Generate Fresh Sample CloudTrail Data
Create synthetic CloudTrail logs for testing and simulation:
```bash
python3 cloudtrail_analyzer.py --generate-samples
```

---

## 🛡️ Cloud Defense & Detection Engineering Best Practices

1. **Enforce Least Privilege IAM**: Restrict permissions with Service Control Policies (SCPs) and permission boundaries; eliminate wildcard permissions (`*`) in production roles.
2. **Mandatory Hardware MFA on Root**: Lock away AWS root credentials, enable hardware security key (FIDO2) MFA, and alert immediately on any root account logon or API invocation.
3. **Multi-Region CloudTrail with Integrity Validation**: Enable CloudTrail across all regions, enable log file validation (SHA-256 digests), and forward logs to a centralized, write-once-read-many (WORM) S3 bucket.
4. **Enforce S3 Block Public Access**: Apply S3 Block Public Access at the AWS account level to prevent accidental public data exposure.
5. **Continuous Compliance with AWS Config**: Implement AWS Config rules to monitor and remediate unauthorized security group changes and IAM policy drifts automatically.

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and cloud security laboratory purposes**. Always obtain explicit authorization before collecting or analyzing CloudTrail audit logs from accounts you do not own.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
