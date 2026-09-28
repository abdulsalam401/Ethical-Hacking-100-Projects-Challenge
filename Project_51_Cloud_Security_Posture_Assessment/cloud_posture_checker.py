#!/usr/bin/env python3
"""
==============================================================
  PROJECT #51 — Cloud Security Posture Assessment (AWS)
  Multi-module CSPM (Cloud Security Posture Management) Tool
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only scan cloud accounts you own or have permission to assess
- This is a cybersecurity learning tool

FEATURES:
- IAM misconfigurations (root MFA, access key age, password policy)
- S3 bucket security (public access, encryption, versioning, logging)
- Network security (open security groups, management ports)
- CIS AWS Foundations Benchmark mapping
- HTML compliance report

DEFENSES AGAINST CLOUD MISCONFIGURATIONS:
1. Enable MFA for all users (especially root)
2. Rotate access keys regularly (90 days max)
3. Block public S3 access by default
4. Enable encryption at rest and in transit
5. Restrict security groups to known IPs
6. Use AWS Config and Security Hub
7. Implement least privilege IAM policies
==============================================================

USAGE:
--------
  # Run in simulation mode (no AWS credentials needed)
  python cloud_posture_checker.py --simulate

  # Run against real AWS account
  python cloud_posture_checker.py --scan

  # With custom output
  python cloud_posture_checker.py --scan --output report.html
==============================================================

"""

import os
import sys
import json
from datetime import datetime, timedelta
from collections import defaultdict

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    class Fore:
        RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; MAGENTA=''; WHITE=''
        LIGHTBLACK_EX=''; LIGHTRED_EX=''; LIGHTGREEN_EX=''; LIGHTYELLOW_EX=''
        LIGHTBLUE_EX=''; LIGHTMAGENTA_EX=''; LIGHTCYAN_EX=''
    class Style:
        BRIGHT=''; DIM=''; RESET_ALL=''

class Colors:
    HEADER = Fore.CYAN + Style.BRIGHT
    OKBLUE = Fore.BLUE + Style.BRIGHT
    OKGREEN = Fore.GREEN + Style.BRIGHT
    WARNING = Fore.YELLOW + Style.BRIGHT
    FAIL = Fore.RED + Style.BRIGHT
    ENDC = Style.RESET_ALL
    BOLD = Style.BRIGHT
    DIM = Fore.LIGHTBLACK_EX
    MAGENTA = Fore.MAGENTA + Style.BRIGHT
    RED = Fore.RED + Style.BRIGHT
    YELLOW = Fore.YELLOW + Style.BRIGHT
    GREEN = Fore.GREEN + Style.BRIGHT
    CYAN = Fore.CYAN + Style.BRIGHT

class CloudPostureChecker:
    def __init__(self, output_file="cloud_posture_report.html", verbose=False, simulation=False):
        self.output_file = output_file
        self.verbose = verbose
        self.simulation = simulation
        self.findings = []
        self.summary = {
            'total_checks': 0,
            'passed': 0,
            'failed': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }
        self.cis_controls = defaultdict(list)
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #51 — Cloud Security Posture Assessment{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Multi-module CSPM Tool (AWS){Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only scan cloud accounts you own or have permission to assess.{Colors.ENDC}\n")
        
        if self.simulation:
            print(f"{Colors.MAGENTA}[*] SIMULATION MODE - No AWS credentials required{Colors.ENDC}\n")
        else:
            print(f"{Colors.OKGREEN}[*] LIVE MODE - Connecting to AWS{Colors.ENDC}\n")
    
    def add_finding(self, check_id, title, description, severity, cis_control, resource, remediation):
        """Add a security finding"""
        finding = {
            'check_id': check_id,
            'title': title,
            'description': description,
            'severity': severity,
            'cis_control': cis_control,
            'resource': resource,
            'remediation': remediation,
            'timestamp': datetime.now().isoformat()
        }
        
        self.findings.append(finding)
        self.cis_controls[cis_control].append(finding)
        self.summary['total_checks'] += 1
        
        if severity == 'CRITICAL':
            self.summary['critical'] += 1
            self.summary['failed'] += 1
        elif severity == 'HIGH':
            self.summary['high'] += 1
            self.summary['failed'] += 1
        elif severity == 'MEDIUM':
            self.summary['medium'] += 1
            self.summary['failed'] += 1
        elif severity == 'LOW':
            self.summary['low'] += 1
            self.summary['failed'] += 1
        else:
            self.summary['passed'] += 1
        
        severity_color = Colors.FAIL if severity in ['CRITICAL', 'HIGH'] else Colors.WARNING if severity == 'MEDIUM' else Colors.DIM
        print(f"{severity_color}[{severity}] {title} - {resource}{Colors.ENDC}")
        
        return finding
    
    # ==========================================================
    # IAM CHECKS
    # ==========================================================
    
    def check_root_mfa(self):
        """Check if root account has MFA enabled (CIS 1.5)"""
        print(f"{Colors.OKBLUE}[*] Checking root account MFA...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Root MFA is DISABLED (misconfiguration)
            self.add_finding(
                check_id='CIS-1.5',
                title='Root Account MFA Disabled',
                description='The root account does not have MFA enabled. This is a critical security risk.',
                severity='CRITICAL',
                cis_control='CIS 1.5 - Ensure MFA is enabled for the root user',
                resource='Root Account',
                remediation='Enable MFA for the root account immediately in IAM console.'
            )
        else:
            try:
                iam = boto3.client('iam')
                summary = iam.get_account_summary()
                
                if summary['SummaryMap'].get('AccountMFAEnabled', 0) == 1:
                    print(f"{Colors.OKGREEN}[✓] Root MFA is enabled{Colors.ENDC}")
                    self.summary['passed'] += 1
                else:
                    self.add_finding(
                        check_id='CIS-1.5',
                        title='Root Account MFA Disabled',
                        description='The root account does not have MFA enabled.',
                        severity='CRITICAL',
                        cis_control='CIS 1.5 - Ensure MFA is enabled for the root user',
                        resource='Root Account',
                        remediation='Enable MFA for the root account immediately.'
                    )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking root MFA: {e}{Colors.ENDC}")
    
    def check_access_key_age(self):
        """Check for access keys older than 90 days (CIS 1.14)"""
        print(f"{Colors.OKBLUE}[*] Checking access key age...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Access key is 120 days old (expired)
            self.add_finding(
                check_id='CIS-1.14',
                title='Access Key Older Than 90 Days',
                description='User "john.doe" has an access key that is 120 days old.',
                severity='HIGH',
                cis_control='CIS 1.14 - Ensure access keys are rotated every 90 days or less',
                resource='IAM User: john.doe (Key: AKIA****EXAMPLE)',
                remediation='Rotate access keys every 90 days. Deactivate old keys.'
            )
            
            # Simulate: Another old key
            self.add_finding(
                check_id='CIS-1.14',
                title='Access Key Older Than 90 Days',
                description='User "dev.service" has an access key that is 365 days old.',
                severity='HIGH',
                cis_control='CIS 1.14 - Ensure access keys are rotated every 90 days or less',
                resource='IAM User: dev.service (Key: AKIA****EXAMPLE2)',
                remediation='Rotate access keys every 90 days. Deactivate old keys.'
            )
        else:
            try:
                iam = boto3.client('iam')
                users = iam.list_users()['Users']
                current_time = datetime.now()
                
                for user in users:
                    keys = iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']
                    for key in keys:
                        if key['Status'] == 'Active':
                            age = (current_time - key['CreateDate'].replace(tzinfo=None)).days
                            if age > 90:
                                self.add_finding(
                                    check_id='CIS-1.14',
                                    title='Access Key Older Than 90 Days',
                                    description=f'User "{user["UserName"]}" has an access key that is {age} days old.',
                                    severity='HIGH',
                                    cis_control='CIS 1.14 - Ensure access keys are rotated every 90 days or less',
                                    resource=f'IAM User: {user["UserName"]} (Key: {key["AccessKeyId"]})',
                                    remediation='Rotate access keys every 90 days. Deactivate old keys.'
                                )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking access keys: {e}{Colors.ENDC}")
    
    def check_password_policy(self):
        """Check password policy strength (CIS 1.8)"""
        print(f"{Colors.OKBLUE}[*] Checking password policy...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Weak password policy (no min length, no complexity)
            self.add_finding(
                check_id='CIS-1.8',
                title='Weak Password Policy',
                description='Password policy does not require minimum length of 14 characters.',
                severity='HIGH',
                cis_control='CIS 1.8 - Ensure IAM password policy requires minimum length of 14 or greater',
                resource='IAM Password Policy',
                remediation='Set password policy: Minimum length 14, require uppercase, lowercase, numbers, symbols.'
            )
            
            self.add_finding(
                check_id='CIS-1.9',
                title='Weak Password Policy',
                description='Password policy does not require symbols.',
                severity='MEDIUM',
                cis_control='CIS 1.9 - Ensure IAM password policy requires at least one symbol',
                resource='IAM Password Policy',
                remediation='Require at least one symbol in password policy.'
            )
        else:
            try:
                iam = boto3.client('iam')
                policy = iam.get_account_password_policy()['PasswordPolicy']
                
                checks = [
                    ('MinimumPasswordLength', 14, 'CIS 1.8', 'Minimum length of 14 characters', 'HIGH'),
                    ('RequireSymbols', True, 'CIS 1.9', 'At least one symbol', 'MEDIUM'),
                    ('RequireNumbers', True, 'CIS 1.10', 'At least one number', 'MEDIUM'),
                    ('RequireUppercaseCharacters', True, 'CIS 1.11', 'At least one uppercase letter', 'MEDIUM'),
                    ('RequireLowercaseCharacters', True, 'CIS 1.12', 'At least one lowercase letter', 'MEDIUM'),
                ]
                
                for setting, expected, cis, desc, severity in checks:
                    actual = policy.get(setting, 'Not Set')
                    if actual != expected:
                        self.add_finding(
                            check_id=cis,
                            title=f'Weak Password Policy: {desc}',
                            description=f'Password policy does not require {desc}.',
                            severity=severity,
                            cis_control=f'{cis} - {desc}',
                            resource='IAM Password Policy',
                            remediation=f'Enable "{setting}" in password policy.'
                        )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking password policy: {e}{Colors.ENDC}")
    
    def check_users_without_mfa(self):
        """Check for users without MFA (CIS 1.2)"""
        print(f"{Colors.OKBLUE}[*] Checking users without MFA...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: 3 users without MFA
            users_without_mfa = ['admin.user', 'developer', 'contractor']
            self.add_finding(
                check_id='CIS-1.2',
                title='Users Without MFA',
                description=f'Users without MFA enabled: {", ".join(users_without_mfa)}',
                severity='HIGH',
                cis_control='CIS 1.2 - Ensure MFA is enabled for all IAM users',
                resource='IAM Users',
                remediation='Enable MFA for all IAM users, especially those with console access.'
            )
        else:
            try:
                iam = boto3.client('iam')
                users = iam.list_users()['Users']
                users_without_mfa = []
                
                for user in users:
                    mfa_devices = iam.list_mfa_devices(UserName=user['UserName'])['MFADevices']
                    if not mfa_devices:
                        users_without_mfa.append(user['UserName'])
                
                if users_without_mfa:
                    self.add_finding(
                        check_id='CIS-1.2',
                        title='Users Without MFA',
                        description=f'{len(users_without_mfa)} users without MFA: {", ".join(users_without_mfa[:5])}',
                        severity='HIGH',
                        cis_control='CIS 1.2 - Ensure MFA is enabled for all IAM users',
                        resource='IAM Users',
                        remediation='Enable MFA for all IAM users.'
                    )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking user MFA: {e}{Colors.ENDC}")
    
    # ==========================================================
    # S3 BUCKET CHECKS
    # ==========================================================
    
    def check_s3_public_access(self):
        """Check S3 bucket public access (CIS 2.1.4)"""
        print(f"{Colors.OKBLUE}[*] Checking S3 public access...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Public bucket found
            self.add_finding(
                check_id='CIS-2.1.4',
                title='S3 Bucket Publicly Accessible',
                description='Bucket "sensitive-data-bucket" has public access enabled.',
                severity='CRITICAL',
                cis_control='CIS 2.1.4 - Ensure S3 bucket public access is blocked',
                resource='S3 Bucket: sensitive-data-bucket',
                remediation='Enable "Block all public access" on the S3 bucket.'
            )
            
            # Simulate: Another public bucket
            self.add_finding(
                check_id='CIS-2.1.4',
                title='S3 Bucket Publicly Accessible',
                description='Bucket "backup-bucket-2024" has public access enabled.',
                severity='CRITICAL',
                cis_control='CIS 2.1.4 - Ensure S3 bucket public access is blocked',
                resource='S3 Bucket: backup-bucket-2024',
                remediation='Enable "Block all public access" on the S3 bucket.'
            )
        else:
            try:
                s3 = boto3.client('s3')
                buckets = s3.list_buckets()['Buckets']
                
                for bucket in buckets:
                    try:
                        pab = s3.get_public_access_block(Bucket=bucket['Name'])
                        config = pab['PublicAccessBlockConfiguration']
                        
                        if not all([
                            config.get('BlockPublicAcls', False),
                            config.get('IgnorePublicAcls', False),
                            config.get('BlockPublicPolicy', False),
                            config.get('RestrictPublicBuckets', False)
                        ]):
                            self.add_finding(
                                check_id='CIS-2.1.4',
                                title='S3 Bucket Public Access Not Blocked',
                                description=f'Bucket "{bucket["Name"]}" has public access not fully blocked.',
                                severity='CRITICAL',
                                cis_control='CIS 2.1.4 - Ensure S3 bucket public access is blocked',
                                resource=f'S3 Bucket: {bucket["Name"]}',
                                remediation='Enable "Block all public access" on the S3 bucket.'
                            )
                    except ClientError:
                        # No public access block configured
                        self.add_finding(
                            check_id='CIS-2.1.4',
                            title='S3 Bucket Public Access Not Blocked',
                            description=f'Bucket "{bucket["Name"]}" has no public access block configured.',
                            severity='CRITICAL',
                            cis_control='CIS 2.1.4 - Ensure S3 bucket public access is blocked',
                            resource=f'S3 Bucket: {bucket["Name"]}',
                            remediation='Enable "Block all public access" on the S3 bucket.'
                        )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking S3 buckets: {e}{Colors.ENDC}")
    
    def check_s3_encryption(self):
        """Check S3 bucket encryption (CIS 2.1.1)"""
        print(f"{Colors.OKBLUE}[*] Checking S3 encryption...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Unencrypted bucket
            self.add_finding(
                check_id='CIS-2.1.1',
                title='S3 Bucket Encryption Disabled',
                description='Bucket "logs-bucket" does not have default encryption enabled.',
                severity='HIGH',
                cis_control='CIS 2.1.1 - Ensure S3 bucket encryption is enabled',
                resource='S3 Bucket: logs-bucket',
                remediation='Enable default encryption (AES-256 or AWS-KMS) on the S3 bucket.'
            )
        else:
            try:
                s3 = boto3.client('s3')
                buckets = s3.list_buckets()['Buckets']
                
                for bucket in buckets:
                    try:
                        enc = s3.get_bucket_encryption(Bucket=bucket['Name'])
                        # If no exception, encryption is enabled
                    except ClientError:
                        self.add_finding(
                            check_id='CIS-2.1.1',
                            title='S3 Bucket Encryption Disabled',
                            description=f'Bucket "{bucket["Name"]}" does not have default encryption.',
                            severity='HIGH',
                            cis_control='CIS 2.1.1 - Ensure S3 bucket encryption is enabled',
                            resource=f'S3 Bucket: {bucket["Name"]}',
                            remediation='Enable default encryption on the S3 bucket.'
                        )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking S3 encryption: {e}{Colors.ENDC}")
    
    def check_s3_versioning(self):
        """Check S3 bucket versioning (CIS 2.1.3)"""
        print(f"{Colors.OKBLUE}[*] Checking S3 versioning...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Versioning disabled
            self.add_finding(
                check_id='CIS-2.1.3',
                title='S3 Bucket Versioning Disabled',
                description='Bucket "data-bucket" does not have versioning enabled.',
                severity='MEDIUM',
                cis_control='CIS 2.1.3 - Ensure S3 bucket versioning is enabled',
                resource='S3 Bucket: data-bucket',
                remediation='Enable versioning on the S3 bucket to protect against accidental deletion.'
            )
        else:
            try:
                s3 = boto3.client('s3')
                buckets = s3.list_buckets()['Buckets']
                
                for bucket in buckets:
                    try:
                        versioning = s3.get_bucket_versioning(Bucket=bucket['Name'])
                        if versioning.get('Status') != 'Enabled':
                            self.add_finding(
                                check_id='CIS-2.1.3',
                                title='S3 Bucket Versioning Disabled',
                                description=f'Bucket "{bucket["Name"]}" does not have versioning enabled.',
                                severity='MEDIUM',
                                cis_control='CIS 2.1.3 - Ensure S3 bucket versioning is enabled',
                                resource=f'S3 Bucket: {bucket["Name"]}',
                                remediation='Enable versioning on the S3 bucket.'
                            )
                    except:
                        pass
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking S3 versioning: {e}{Colors.ENDC}")
    
    def check_s3_logging(self):
        """Check S3 bucket logging (CIS 2.1.2)"""
        print(f"{Colors.OKBLUE}[*] Checking S3 logging...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Logging disabled
            self.add_finding(
                check_id='CIS-2.1.2',
                title='S3 Bucket Logging Disabled',
                description='Bucket "data-bucket" does not have access logging enabled.',
                severity='MEDIUM',
                cis_control='CIS 2.1.2 - Ensure S3 bucket logging is enabled',
                resource='S3 Bucket: data-bucket',
                remediation='Enable access logging on the S3 bucket.'
            )
        else:
            try:
                s3 = boto3.client('s3')
                buckets = s3.list_buckets()['Buckets']
                
                for bucket in buckets:
                    try:
                        logging = s3.get_bucket_logging(Bucket=bucket['Name'])
                        if 'LoggingEnabled' not in logging:
                            self.add_finding(
                                check_id='CIS-2.1.2',
                                title='S3 Bucket Logging Disabled',
                                description=f'Bucket "{bucket["Name"]}" does not have logging enabled.',
                                severity='MEDIUM',
                                cis_control='CIS 2.1.2 - Ensure S3 bucket logging is enabled',
                                resource=f'S3 Bucket: {bucket["Name"]}',
                                remediation='Enable access logging on the S3 bucket.'
                            )
                    except:
                        pass
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking S3 logging: {e}{Colors.ENDC}")
    
    # ==========================================================
    # NETWORK SECURITY CHECKS
    # ==========================================================
    
    def check_security_groups(self):
        """Check security groups for open rules (CIS 4.1, 4.2)"""
        print(f"{Colors.OKBLUE}[*] Checking security groups...{Colors.ENDC}")
        
        if self.simulation:
            # Simulate: Open SSH to world
            self.add_finding(
                check_id='CIS-4.1',
                title='SSH Open to 0.0.0.0/0',
                description='Security group "sg-web-server" allows SSH (22) from 0.0.0.0/0.',
                severity='CRITICAL',
                cis_control='CIS 4.1 - Ensure no security groups allow ingress from 0.0.0.0/0 to port 22',
                resource='Security Group: sg-web-server (22/tcp)',
                remediation='Restrict SSH access to known IP ranges only.'
            )
            
            # Simulate: Open RDP to world
            self.add_finding(
                check_id='CIS-4.2',
                title='RDP Open to 0.0.0.0/0',
                description='Security group "sg-windows" allows RDP (3389) from 0.0.0.0/0.',
                severity='CRITICAL',
                cis_control='CIS 4.2 - Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389',
                resource='Security Group: sg-windows (3389/tcp)',
                remediation='Restrict RDP access to known IP ranges only.'
            )
            
            # Simulate: Open all ports
            self.add_finding(
                check_id='CIS-4.3',
                title='All Ports Open to 0.0.0.0/0',
                description='Security group "sg-misconfigured" allows all traffic from 0.0.0.0/0.',
                severity='CRITICAL',
                cis_control='CIS 4.3 - Ensure no security groups allow ingress from 0.0.0.0/0 to all ports',
                resource='Security Group: sg-misconfigured (0-65535)',
                remediation='Restrict security group rules to specific ports and IP ranges.'
            )
        else:
            try:
                ec2 = boto3.client('ec2')
                security_groups = ec2.describe_security_groups()['SecurityGroups']
                
                for sg in security_groups:
                    for rule in sg.get('IpPermissions', []):
                        from_port = rule.get('FromPort', 0)
                        to_port = rule.get('ToPort', 65535)
                        
                        for ip_range in rule.get('IpRanges', []):
                            if ip_range.get('CidrIp') == '0.0.0.0/0':
                                # Check for dangerous ports
                                dangerous_ports = {
                                    22: ('CIS-4.1', 'SSH', 'CRITICAL'),
                                    3389: ('CIS-4.2', 'RDP', 'CRITICAL'),
                                }
                                
                                for port, (cis, service, severity) in dangerous_ports.items():
                                    if from_port <= port <= to_port:
                                        self.add_finding(
                                            check_id=cis,
                                            title=f'{service} Open to 0.0.0.0/0',
                                            description=f'Security group "{sg["GroupName"]}" allows {service} ({port}) from anywhere.',
                                            severity=severity,
                                            cis_control=f'{cis} - Restrict {service} access',
                                            resource=f'Security Group: {sg["GroupName"]} ({port}/tcp)',
                                            remediation=f'Restrict {service} access to known IP ranges.'
                                        )
                                
                                # Check for all ports open
                                if from_port == 0 and to_port == 65535:
                                    self.add_finding(
                                        check_id='CIS-4.3',
                                        title='All Ports Open to 0.0.0.0/0',
                                        description=f'Security group "{sg["GroupName"]}" allows all traffic from anywhere.',
                                        severity='CRITICAL',
                                        cis_control='CIS 4.3 - Restrict all ports',
                                        resource=f'Security Group: {sg["GroupName"]}',
                                        remediation='Restrict security group rules.'
                                    )
            except Exception as e:
                print(f"{Colors.FAIL}[-] Error checking security groups: {e}{Colors.ENDC}")
    
    def generate_report(self):
        """Generate HTML compliance report"""
        print(f"\n{Colors.OKBLUE}[*] Generating compliance report...{Colors.ENDC}")
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Cloud Security Posture Assessment Report</title>
    <style>
        body {{font-family:'Segoe UI',sans-serif;background:#1a1a2e;color:#e0e0e0;padding:20px;}}
        .container {{max-width:1200px;margin:0 auto;}}
        .header {{background:linear-gradient(135deg,#16213e,#0f3460);padding:30px;border-radius:10px;margin-bottom:20px;}}
        .header h1 {{color:#00d4ff;}}
        .header .warning {{color:#ff4444;font-weight:bold;}}
        .section {{background:#2d2d44;padding:20px;border-radius:10px;margin:15px 0;}}
        .section h2 {{color:#00d4ff;border-bottom:1px solid #3d3d5a;padding-bottom:10px;}}
        .stats {{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:15px;margin:20px 0;}}
        .stat-card {{background:#2d2d44;padding:20px;border-radius:10px;text-align:center;}}
        .stat-card .number {{font-size:32px;font-weight:bold;color:#00d4ff;}}
        .stat-card .label {{color:#888;font-size:12px;margin-top:5px;}}
        .stat-card.critical .number {{color:#ff0040;}}
        .stat-card.high .number {{color:#ff4444;}}
        .stat-card.medium .number {{color:#ffa500;}}
        .stat-card.good .number {{color:#00ff88;}}
        .finding {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .finding.critical {{border-color:#ff0040;}}
        .finding.high {{border-color:#ff4444;}}
        .finding.medium {{border-color:#ffa500;}}
        .finding .title {{color:#00d4ff;font-weight:bold;}}
        .finding .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .finding .cis {{font-size:12px;color:#888;}}
        .finding .resource {{font-family:monospace;font-size:12px;color:#ffa500;}}
        .finding .remediation {{font-size:12px;color:#888;background:#1a1a3e;padding:8px;border-radius:4px;margin-top:5px;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>☁️ Cloud Security Posture Assessment</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Mode: {'SIMULATION' if self.simulation else 'LIVE AWS'}</p>
        <p>Total Checks: {self.summary['total_checks']} | Failed: {self.summary['failed']}</p>
    </div>
    
    <div class="stats">
        <div class="stat-card critical">
            <div class="number">{self.summary['critical']}</div>
            <div class="label">Critical</div>
        </div>
        <div class="stat-card high">
            <div class="number">{self.summary['high']}</div>
            <div class="label">High</div>
        </div>
        <div class="stat-card medium">
            <div class="number">{self.summary['medium']}</div>
            <div class="label">Medium</div>
        </div>
        <div class="stat-card">
            <div class="number">{self.summary['low']}</div>
            <div class="label">Low</div>
        </div>
        <div class="stat-card good">
            <div class="number">{self.summary['passed']}</div>
            <div class="label">Passed</div>
        </div>
    </div>
    
    <div class="section">
        <h2>📊 CIS Benchmark Summary</h2>
        <table style="width:100%;border-collapse:collapse;">
            <tr><th style="color:#00d4ff;text-align:left;padding:10px;">CIS Control</th><th style="color:#00d4ff;text-align:left;padding:10px;">Findings</th></tr>"""
        
        for control, findings in sorted(self.cis_controls.items()):
            html += f"""
            <tr>
                <td style="padding:10px;border-bottom:1px solid #3d3d5a;">{control}</td>
                <td style="padding:10px;border-bottom:1px solid #3d3d5a;">{len(findings)}</td>
            </tr>"""
        
        html += """
        </table>
    </div>
    
    <div class="section">
        <h2>⚠️ Findings</h2>"""
        
        # Sort findings by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_findings = sorted(self.findings, key=lambda x: severity_order.get(x['severity'], 4))
        
        for finding in sorted_findings:
            sev_class = finding['severity'].lower()
            html += f"""
        <div class="finding {sev_class}">
            <div>
                <span class="title">{finding['title']}</span>
                <span class="sev sev-{sev_class}">[{finding['severity']}]</span>
            </div>
            <div style="color:#ccc;">{finding['description']}</div>
            <div class="cis">🔗 {finding['cis_control']}</div>
            <div class="resource">📦 {finding['resource']}</div>
            <div class="remediation">🛠️ {finding['remediation']}</div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Cloud Misconfigurations</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Enable MFA Everywhere</td><td>Root and all IAM users must have MFA</td></tr>
            <tr><td>Rotate Access Keys</td><td>Every 90 days maximum</td></tr>
            <tr><td>Block Public S3 Access</td><td>Enable at account and bucket level</td></tr>
            <tr><td>Enable Encryption</td><td>At rest and in transit</td></tr>
            <tr><td>Restrict Security Groups</td><td>No 0.0.0.0/0 rules for management ports</td></tr>
            <tr><td>AWS Config Rules</td><td>Continuous compliance monitoring</td></tr>
            <tr><td>Security Hub</td><td>Aggregate findings across services</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Cloud Security Posture Checker | 100 Ethical Hacking Projects</p>
        <p>⚠️ For Educational Purposes Only ⚠️</p>
    </div>
</div>
</body>
</html>"""
        
        with open(self.output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"{Colors.OKGREEN}[+] Report saved to {self.output_file}{Colors.ENDC}")
    
    def print_summary(self):
        """Print summary to terminal"""
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  CLOUD POSTURE ASSESSMENT SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Total Checks: {self.summary['total_checks']}{Colors.ENDC}")
        print(f"{Colors.FAIL}Failed: {self.summary['failed']}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Passed: {self.summary['passed']}{Colors.ENDC}")
        print(f"{Colors.FAIL}Critical: {self.summary['critical']}{Colors.ENDC}")
        print(f"{Colors.FAIL}High: {self.summary['high']}{Colors.ENDC}")
        print(f"{Colors.WARNING}Medium: {self.summary['medium']}{Colors.ENDC}")
        print(f"{Colors.DIM}Low: {self.summary['low']}{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def run(self):
        """Main execution"""
        self.banner()
        
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  RUNNING SECURITY CHECKS{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        # IAM Checks
        print(f"{Colors.HEADER}  IAM CHECKS{Colors.ENDC}")
        print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
        self.check_root_mfa()
        self.check_access_key_age()
        self.check_password_policy()
        self.check_users_without_mfa()
        
        # S3 Checks
        print(f"\n{Colors.HEADER}  S3 BUCKET CHECKS{Colors.ENDC}")
        print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
        self.check_s3_public_access()
        self.check_s3_encryption()
        self.check_s3_versioning()
        self.check_s3_logging()
        
        # Network Checks
        print(f"\n{Colors.HEADER}  NETWORK SECURITY CHECKS{Colors.ENDC}")
        print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
        self.check_security_groups()
        
        # Generate report
        self.generate_report()
        self.print_summary()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Cloud Security Posture Assessment")
    parser.add_argument("--simulate", action="store_true", help="Run in simulation mode")
    parser.add_argument("--scan", action="store_true", help="Run against real AWS account")
    parser.add_argument("--output", default="cloud_posture_report.html", help="HTML report file")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    if not args.simulate and not args.scan:
        print(f"{Colors.WARNING}[!] Please specify --simulate or --scan{Colors.ENDC}")
        sys.exit(1)
    
    checker = CloudPostureChecker(
        output_file=args.output,
        verbose=args.verbose,
        simulation=args.simulate
    )
    
    checker.run()

if __name__ == "__main__":
    main()
