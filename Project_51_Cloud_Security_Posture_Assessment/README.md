# Project 51: Cloud Security Posture Assessment (AWS CSPM)

Part of the **Ethical Hacking 100 Projects Challenge**, this project implements an automated **Cloud Security Posture Management (CSPM)** assessment tool for Amazon Web Services (AWS). It audits cloud environments against industry security baselines and the **CIS AWS Foundations Benchmark**, evaluating IAM configurations, S3 bucket exposure & encryption, and network security groups. The tool exports an executive HTML compliance and posture report with risk scoring, control breakdowns, and actionable remediation steps.

---

## 📌 Project Overview

Cloud misconfigurations represent the leading cause of security incidents and data breaches in cloud infrastructure. Default configurations, overly permissive IAM privileges, and unrestricted security groups leave cloud workloads exposed to external adversaries.

This multi-module CSPM tool automates cloud security hygiene by:
1. **IAM Identity & Credential Auditing**:
   - **Root Account MFA**: Verifies that root account access is guarded by Multi-Factor Authentication (CIS 1.5).
   - **Access Key Rotation**: Flags active programmatic IAM access keys older than 90 days to prevent credential reuse and stale access (CIS 1.14).
   - **Password Policy Compliance**: Audits account password requirements for minimum length (14+ characters), uppercase/lowercase characters, numbers, symbols, and reuse prevention (CIS 1.8).
   - **User MFA Enforcement**: Identifies IAM console users operating without MFA enabled (CIS 1.10).
2. **S3 Storage Security & Exposure Checks**:
   - **Public Access Controls**: Verifies that S3 Block Public Access is strictly enabled on all buckets (CIS 2.1.1).
   - **Encryption at Rest**: Checks whether default server-side encryption (SSE-S3 or SSE-KMS) is enforced across all buckets (CIS 2.1.2).
   - **Bucket Versioning**: Identifies unversioned buckets to ensure protection against accidental deletion or ransomware modification.
   - **Server Access Logging**: Verifies that access logging is active for forensic audit trail retention (CIS 2.1.3).
3. **Network Perimeter & Security Group Auditing**:
   - Analyzes VPC Security Group ingress rules to detect unrestricted inbound access (`0.0.0.0/0` or `::/0`) on sensitive administrative and database ports:
     - SSH (Port 22) & RDP (Port 3389) (CIS 4.1, 4.2)
     - Database ports: MySQL (3306), PostgreSQL (5432), MS SQL (1433), Oracle (1521)
4. **CIS AWS Foundations Benchmark Mapping**:
   - Maps each finding directly to official CIS benchmark recommendations with standardized severity classifications (Critical, High, Medium, Low).
5. **Dual Operation Modes**:
   - **Simulation Mode (`--simulate`)**: Performs an assessment using built-in realistic mock telemetry without requiring live AWS credentials or cloud infrastructure.
   - **Live Scan Mode (`--scan`)**: Connects to an active AWS account using `boto3` and the standard AWS credential chain (`~/.aws/credentials`, environment variables, or IAM role).
6. **Executive HTML Compliance Reporting**:
   - Generates an interactive, responsive HTML audit report (`cloud_posture_report.html` / `cloud_report.html`) complete with compliance pass/fail metrics, visual risk score cards, CIS benchmark mapping tables, and remediation instructions.

---

## 📂 Project Structure

```
Project_51_Cloud_Security_Posture_Assessment/
├── cloud_posture_checker.py   # Core CSPM scanner, CIS benchmark auditor & HTML reporter
├── cloud_report.html          # Sample generated HTML compliance and posture report
└── README.md                  # Project documentation
```

---

## 📦 Requirements & Installation

### Dependencies
- Python 3.8+
- `boto3` (required for live AWS scans)
- `colorama`

### Installation

```bash
# Ubuntu / Debian / WSL
pip3 install boto3 colorama --break-system-packages

# Windows / Virtual Environment
pip install boto3 colorama
```

---

## 🚀 Usage

### 1. Run in Simulation Mode (No AWS Account Required)
Test the CSPM engine against realistic mock cloud infrastructure:
```bash
python3 cloud_posture_checker.py --simulate
```

### 2. Run a Live Scan Against AWS
Scan an active AWS account using your configured AWS credentials:
```bash
# Configure credentials first (if not already set)
aws configure

# Execute live posture assessment
python3 cloud_posture_checker.py --scan
```

### 3. Custom HTML Report Output
Specify a custom destination path for the compliance report:
```bash
python3 cloud_posture_checker.py --simulate --output custom_posture_report.html
```

### 4. Verbose Logging Mode
Display real-time check evaluations and resource identifiers:
```bash
python3 cloud_posture_checker.py --simulate --verbose
```

---

## 🛡️ Cloud Security Best Practices & Defensive Controls

1. **Implement Continuous CSPM**: Automate posture assessments within CI/CD pipelines and production environments using tools like AWS Security Hub and AWS Config.
2. **Apply Zero Trust IAM**: Never use the root account for daily administration; enforce least-privilege IAM policies with permission boundaries and role-based access control (RBAC).
3. **Account-Level S3 Public Access Block**: Enable S3 Block Public Access at the AWS account level to prevent accidental data leaks across all existing and future buckets.
4. **Eliminate Public Management Ports**: Replace open SSH (port 22) and RDP (port 3389) ingress rules with AWS Systems Manager Session Manager (SSM) or private bastion VPNs.
5. **Automate Key Lifecycle Management**: Enforce maximum 90-day access key rotation and favor temporary credentials via IAM roles and AWS IAM Identity Center (Single Sign-On).

---

## ⚠️ Ethical Notice

This project is created strictly for **educational, defensive research, and authorized cloud posture audits**. Do not attempt to run live scans against cloud accounts or AWS environments without explicit written authorization from the account owner.

---

## 🧭 Back To Repository Index

Return to the main project catalog in [../README.md](../README.md).
