#!/usr/bin/env python3
"""
==============================================================
  PROJECT #47 — AWS CloudTrail Analyzer
  Cloud security monitoring and detection engineering
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only analyze logs you own or have permission to analyze
- This is a cybersecurity learning tool

FEATURES:
- Parse CloudTrail logs (JSON format)
- Detect suspicious IAM activity:
  - Privilege escalation (IAM policy attachments, role assumptions)
  - Unusual API calls (large EC2 instances)
  - S3 bucket policy changes (public exposure)
  - Root user activity
  - Failed API calls (brute force)
- HTML report with findings, timeline, recommendations

DEFENSES AGAINST CLOUD THREATS:
1. Least privilege IAM policies
2. Multi-factor authentication (MFA)
3. AWS Config rules
4. CloudTrail monitoring
5. S3 block public access
6. Security Hub integration
==============================================================

USAGE:
--------
  # Analyze CloudTrail log file
  python cloudtrail_analyzer.py --file cloudtrail.json
  
  # Analyze directory of CloudTrail logs
  python cloudtrail_analyzer.py --dir logs/
  
  # Generate sample CloudTrail logs
  python cloudtrail_analyzer.py --generate-samples
  
  # With custom output
  python cloudtrail_analyzer.py --file cloudtrail.json --output report.html
==============================================================

"""

import os
import sys
import json
import re
from datetime import datetime
from collections import defaultdict, Counter
from pathlib import Path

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

class CloudTrailAnalyzer:
    def __init__(self, output_file="cloudtrail_report.html", verbose=False):
        self.output_file = output_file
        self.verbose = verbose
        self.events = []
        self.findings = []
        self.timeline = []
        self.user_activity = defaultdict(list)
        self.api_calls = Counter()
        self.failed_calls = Counter()
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #47 — AWS CloudTrail Analyzer{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Cloud security monitoring and detection engineering{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only analyze logs you own or have permission to analyze.{Colors.ENDC}\n")
    
    def load_cloudtrail_file(self, filepath):
        """Load a CloudTrail log file"""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            
            # Handle different CloudTrail formats
            if 'Records' in data:
                events = data['Records']
            elif isinstance(data, list):
                events = data
            else:
                events = [data]
            
            for event in events:
                if 'eventTime' in event:
                    self.events.append(event)
                    self.user_activity[event.get('userIdentity', {}).get('userName', 'Unknown')].append(event)
                    self.api_calls[event.get('eventName', 'Unknown')] += 1
                    
                    # Track failed calls
                    if event.get('errorCode'):
                        self.failed_calls[event.get('eventName', 'Unknown')] += 1
            
            print(f"{Colors.OKGREEN}[+] Loaded {len(self.events)} events from {filepath}{Colors.ENDC}")
            return True
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Failed to load {filepath}: {e}{Colors.ENDC}")
            return False
    
    def load_cloudtrail_directory(self, dirpath):
        """Load all CloudTrail logs from a directory"""
        print(f"{Colors.OKBLUE}[*] Loading logs from {dirpath}...{Colors.ENDC}")
        
        json_files = list(Path(dirpath).glob('*.json')) + list(Path(dirpath).glob('*.jsonl'))
        
        if not json_files:
            print(f"{Colors.WARNING}[!] No JSON files found in {dirpath}{Colors.ENDC}")
            return False
        
        print(f"{Colors.OKGREEN}[+] Found {len(json_files)} log files{Colors.ENDC}")
        
        total_events = 0
        for json_file in json_files:
            if self.load_cloudtrail_file(str(json_file)):
                total_events += len(self.events)
        
        print(f"{Colors.OKGREEN}[+] Total events loaded: {len(self.events)}{Colors.ENDC}")
        return True
    
    def generate_sample_logs(self):
        """Generate sample CloudTrail logs with suspicious activity"""
        print(f"{Colors.OKBLUE}[*] Generating sample CloudTrail logs...{Colors.ENDC}")
        
        samples_dir = "sample_cloudtrail_logs"
        os.makedirs(samples_dir, exist_ok=True)
        
        base_time = datetime.now().isoformat().replace('+00:00', 'Z')
        
        sample_events = [
            # Normal event
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "john.doe",
                    "arn": "arn:aws:iam::123456789012:user/john.doe"
                },
                "eventTime": base_time,
                "eventName": "ListBuckets",
                "eventSource": "s3.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "192.168.1.100",
                "userAgent": "aws-cli/2.0.0",
                "errorCode": "",
                "responseElements": None
            },
            # Privilege escalation - AttachUserPolicy
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "john.doe",
                    "arn": "arn:aws:iam::123456789012:user/john.doe"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "AttachUserPolicy",
                "eventSource": "iam.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "192.168.1.100",
                "userAgent": "aws-cli/2.0.0",
                "requestParameters": {
                    "userName": "john.doe",
                    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
                },
                "errorCode": "",
                "responseElements": None
            },
            # Unusual API call - RunInstances (large instance)
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "john.doe",
                    "arn": "arn:aws:iam::123456789012:user/john.doe"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "RunInstances",
                "eventSource": "ec2.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "192.168.1.100",
                "userAgent": "aws-cli/2.0.0",
                "requestParameters": {
                    "instanceType": "p4d.24xlarge",
                    "minCount": 1,
                    "maxCount": 1
                },
                "errorCode": "",
                "responseElements": None
            },
            # S3 bucket policy change (public exposure)
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "john.doe",
                    "arn": "arn:aws:iam::123456789012:user/john.doe"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "PutBucketPolicy",
                "eventSource": "s3.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "192.168.1.100",
                "userAgent": "aws-cli/2.0.0",
                "requestParameters": {
                    "bucketName": "sensitive-data-bucket",
                    "policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::sensitive-data-bucket/*\"}]}"
                },
                "errorCode": "",
                "responseElements": None
            },
            # Root user activity
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "Root",
                    "userName": "root",
                    "arn": "arn:aws:iam::123456789012:root"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "CreateAccessKey",
                "eventSource": "iam.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "10.0.0.50",
                "userAgent": "aws-cli/2.0.0",
                "errorCode": "",
                "responseElements": None
            },
            # Failed API call - brute force
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "attacker",
                    "arn": "arn:aws:iam::123456789012:user/attacker"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "AssumeRole",
                "eventSource": "sts.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "10.0.0.100",
                "userAgent": "aws-cli/2.0.0",
                "errorCode": "AccessDenied",
                "responseElements": None
            },
            # Another failed call
            {
                "eventVersion": "1.08",
                "userIdentity": {
                    "type": "IAMUser",
                    "userName": "attacker",
                    "arn": "arn:aws:iam::123456789012:user/attacker"
                },
                "eventTime": (datetime.now().isoformat().replace('+00:00', 'Z')),
                "eventName": "AssumeRole",
                "eventSource": "sts.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "10.0.0.100",
                "userAgent": "aws-cli/2.0.0",
                "errorCode": "AccessDenied",
                "responseElements": None
            }
        ]
        
        # Write to file
        output_file = f"{samples_dir}/cloudtrail_sample.json"
        with open(output_file, 'w') as f:
            json.dump(sample_events, f, indent=2)
        
        print(f"{Colors.OKGREEN}[+] Sample CloudTrail logs saved to {output_file}{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Events include: normal activity, privilege escalation, EC2 large instance, S3 public policy, root user activity, failed API calls{Colors.ENDC}")
        return True
    
    def detect_privilege_escalation(self):
        """Detect privilege escalation attempts"""
        print(f"{Colors.OKBLUE}[*] Detecting privilege escalation...{Colors.ENDC}")
        
        findings = []
        privileged_actions = [
            'AttachUserPolicy', 'AttachGroupPolicy', 'AttachRolePolicy',
            'PutUserPolicy', 'PutGroupPolicy', 'PutRolePolicy',
            'CreateAccessKey', 'CreateUser', 'CreateRole',
            'UpdateAssumeRolePolicy', 'PassRole'
        ]
        
        for event in self.events:
            event_name = event.get('eventName', '')
            if event_name in privileged_actions:
                user = event.get('userIdentity', {}).get('userName', 'Unknown')
                finding = {
                    'timestamp': event.get('eventTime', ''),
                    'event_name': event_name,
                    'user': user,
                    'source_ip': event.get('sourceIPAddress', 'Unknown'),
                    'details': f"Privilege escalation attempt: {event_name} by {user}",
                    'severity': 'HIGH',
                    'type': 'PRIVILEGE_ESCALATION'
                }
                
                # Check for sensitive policy attachments
                if event_name in ['AttachUserPolicy', 'AttachRolePolicy']:
                    policy_arn = event.get('requestParameters', {}).get('policyArn', '')
                    if 'AdministratorAccess' in policy_arn:
                        finding['details'] += " (AdministratorAccess policy attached!)"
                        finding['severity'] = 'CRITICAL'
                
                findings.append(finding)
                self.findings.append(finding)
        
        if findings:
            print(f"{Colors.FAIL}[!] Found {len(findings)} privilege escalation events{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No privilege escalation detected{Colors.ENDC}")
        
        return findings
    
    def detect_unusual_api_calls(self):
        """Detect unusual API calls (large EC2 instances, etc.)"""
        print(f"{Colors.OKBLUE}[*] Detecting unusual API calls...{Colors.ENDC}")
        
        findings = []
        large_instance_types = ['p4d', 'p5', 'x1e', 'x2gd', 'h1', 'i3', 'r5', 'm5']
        
        for event in self.events:
            event_name = event.get('eventName', '')
            if event_name == 'RunInstances':
                instance_type = event.get('requestParameters', {}).get('instanceType', '')
                if instance_type:
                    is_large = False
                    for large_type in large_instance_types:
                        if large_type in instance_type.lower():
                            is_large = True
                            break
                    
                    if is_large:
                        finding = {
                            'timestamp': event.get('eventTime', ''),
                            'event_name': event_name,
                            'user': event.get('userIdentity', {}).get('userName', 'Unknown'),
                            'source_ip': event.get('sourceIPAddress', 'Unknown'),
                            'details': f"Large EC2 instance launched: {instance_type}",
                            'severity': 'MEDIUM',
                            'type': 'UNUSUAL_API_CALL'
                        }
                        findings.append(finding)
                        self.findings.append(finding)
        
        if findings:
            print(f"{Colors.FAIL}[!] Found {len(findings)} unusual API calls{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No unusual API calls detected{Colors.ENDC}")
        
        return findings
    
    def detect_s3_policy_changes(self):
        """Detect S3 bucket policy changes (public exposure)"""
        print(f"{Colors.OKBLUE}[*] Detecting S3 policy changes...{Colors.ENDC}")
        
        findings = []
        s3_actions = ['PutBucketPolicy', 'PutBucketAcl', 'PutBucketPublicAccessBlock']
        
        for event in self.events:
            event_name = event.get('eventName', '')
            if event_name in s3_actions:
                bucket = event.get('requestParameters', {}).get('bucketName', 'Unknown')
                user = event.get('userIdentity', {}).get('userName', 'Unknown')
                
                finding = {
                    'timestamp': event.get('eventTime', ''),
                    'event_name': event_name,
                    'user': user,
                    'source_ip': event.get('sourceIPAddress', 'Unknown'),
                    'details': f"S3 policy change on bucket '{bucket}' by {user}",
                    'severity': 'HIGH',
                    'type': 'S3_POLICY_CHANGE'
                }
                
                # Check for public access in policy
                if event_name == 'PutBucketPolicy':
                    policy = event.get('requestParameters', {}).get('policy', '')
                    if '"Principal":"*"' in policy or '"Principal": "*"' in policy:
                        finding['details'] += " (Public access granted!)"
                        finding['severity'] = 'CRITICAL'
                
                findings.append(finding)
                self.findings.append(finding)
        
        if findings:
            print(f"{Colors.FAIL}[!] Found {len(findings)} S3 policy changes{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No suspicious S3 policy changes detected{Colors.ENDC}")
        
        return findings
    
    def detect_root_user_activity(self):
        """Detect root user activity"""
        print(f"{Colors.OKBLUE}[*] Detecting root user activity...{Colors.ENDC}")
        
        findings = []
        
        for event in self.events:
            user_type = event.get('userIdentity', {}).get('type', '')
            if user_type == 'Root':
                event_name = event.get('eventName', '')
                finding = {
                    'timestamp': event.get('eventTime', ''),
                    'event_name': event_name,
                    'user': 'root',
                    'source_ip': event.get('sourceIPAddress', 'Unknown'),
                    'details': f"Root user activity: {event_name}",
                    'severity': 'HIGH',
                    'type': 'ROOT_USER_ACTIVITY'
                }
                findings.append(finding)
                self.findings.append(finding)
        
        if findings:
            print(f"{Colors.FAIL}[!] Found {len(findings)} root user activities{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No root user activity detected{Colors.ENDC}")
        
        return findings
    
    def detect_failed_api_calls(self):
        """Detect failed API calls (brute force attempts)"""
        print(f"{Colors.OKBLUE}[*] Detecting failed API calls...{Colors.ENDC}")
        
        findings = []
        failed_events = []
        
        for event in self.events:
            if event.get('errorCode'):
                failed_events.append(event)
        
        if failed_events:
            # Group by user and event name
            grouped = {}
            for event in failed_events:
                user = event.get('userIdentity', {}).get('userName', 'Unknown')
                event_name = event.get('eventName', 'Unknown')
                key = f"{user}:{event_name}"
                if key not in grouped:
                    grouped[key] = []
                grouped[key].append(event)
            
            for key, events in grouped.items():
                if len(events) >= 3:  # More than 3 failures
                    user, event_name = key.split(':', 1)
                    finding = {
                        'timestamp': events[-1].get('eventTime', ''),
                        'event_name': event_name,
                        'user': user,
                        'source_ip': events[-1].get('sourceIPAddress', 'Unknown'),
                        'details': f"Failed API calls: {len(events)} failures for {event_name} by {user}",
                        'severity': 'MEDIUM',
                        'type': 'FAILED_API_CALLS'
                    }
                    findings.append(finding)
                    self.findings.append(finding)
        
        if findings:
            print(f"{Colors.FAIL}[!] Found {len(findings)} failed API call patterns{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No failed API call patterns detected{Colors.ENDC}")
        
        return findings
    
    def build_timeline(self):
        """Build timeline of events"""
        print(f"{Colors.OKBLUE}[*] Building timeline...{Colors.ENDC}")
        
        for finding in self.findings:
            self.timeline.append({
                'timestamp': finding.get('timestamp', ''),
                'type': finding.get('type', ''),
                'description': finding.get('details', ''),
                'severity': finding.get('severity', 'LOW'),
                'user': finding.get('user', 'Unknown'),
                'source_ip': finding.get('source_ip', 'Unknown')
            })
        
        # Sort by timestamp
        self.timeline.sort(key=lambda x: x['timestamp'])
        print(f"{Colors.OKGREEN}[+] Timeline built with {len(self.timeline)} events{Colors.ENDC}")
    
    def generate_report(self):
        """Generate HTML report"""
        print(f"\n{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")
        
        total_findings = len(self.findings)
        
        # Count by severity
        critical = [f for f in self.findings if f.get('severity') == 'CRITICAL']
        high = [f for f in self.findings if f.get('severity') == 'HIGH']
        medium = [f for f in self.findings if f.get('severity') == 'MEDIUM']
        low = [f for f in self.findings if f.get('severity') == 'LOW']
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>AWS CloudTrail Analysis Report</title>
    <style>
        body {{font-family:'Segoe UI',sans-serif;background:#1a1a2e;color:#e0e0e0;padding:20px;}}
        .container {{max-width:1200px;margin:0 auto;}}
        .header {{background:linear-gradient(135deg,#16213e,#0f3460);padding:30px;border-radius:10px;margin-bottom:20px;}}
        .header h1 {{color:#00d4ff;}}
        .header .warning {{color:#ff4444;font-weight:bold;}}
        .section {{background:#2d2d44;padding:20px;border-radius:10px;margin:15px 0;}}
        .section h2 {{color:#00d4ff;border-bottom:1px solid #3d3d5a;padding-bottom:10px;}}
        .stat-box {{display:inline-block;background:#1a1a3e;padding:15px;border-radius:8px;margin:5px;min-width:150px;text-align:center;}}
        .stat-box .value {{font-size:24px;font-weight:bold;color:#00d4ff;}}
        .stat-box .label {{color:#888;font-size:12px;}}
        .finding {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .finding.critical {{border-color:#ff0040;}}
        .finding.high {{border-color:#ff4444;}}
        .finding.medium {{border-color:#ffa500;}}
        .finding .type {{color:#00d4ff;font-weight:bold;}}
        .finding .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .finding .details {{color:#ccc;}}
        .timeline {{background:#1a1a3e;padding:10px;border-radius:4px;margin:5px 0;}}
        .timeline .event {{padding:5px;border-left:3px solid #ffa500;margin:3px 0;}}
        .timeline .event.critical {{border-color:#ff0040;}}
        .timeline .event.high {{border-color:#ff4444;}}
        .timeline .event.medium {{border-color:#ffa500;}}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }}
        .stat-card {{
            background: #2d2d44;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }}
        .stat-card .number {{
            font-size: 32px;
            font-weight: bold;
            color: #00d4ff;
        }}
        .stat-card .label {{
            color: #888;
            font-size: 12px;
            margin-top: 5px;
        }}
        .stat-card.critical .number {{ color: #ff0040; }}
        .stat-card.high .number {{ color: #ff4444; }}
        .stat-card.medium .number {{ color: #ffa500; }}
        .stat-card.low .number {{ color: #4a90d9; }}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
        .table {{width:100%;border-collapse:collapse;}}
        .table th {{color:#00d4ff;text-align:left;padding:10px;border-bottom:1px solid #3d3d5a;}}
        .table td {{padding:10px;border-bottom:1px solid #2d2d44;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>☁️ AWS CloudTrail Analysis Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Total Events: {len(self.events)} | Findings: {total_findings}</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <div class="number">{len(self.events)}</div>
            <div class="label">Total Events</div>
        </div>
        <div class="stat-card critical">
            <div class="number">{len(critical)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="stat-card high">
            <div class="number">{len(high)}</div>
            <div class="label">High</div>
        </div>
        <div class="stat-card medium">
            <div class="number">{len(medium)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="stat-card low">
            <div class="number">{len(low)}</div>
            <div class="label">Low</div>
        </div>
    </div>
    
    <div class="section">
        <h2>📊 Detection Summary</h2>
        <table class="table">
            <tr>
                <th>Detection Type</th>
                <th>Count</th>
                <th>Severity</th>
            </tr>
            <tr>
                <td>Privilege Escalation</td>
                <td>{len([f for f in self.findings if f.get('type') == 'PRIVILEGE_ESCALATION'])}</td>
                <td style="color:#ff0040;">HIGH/CRITICAL</td>
            </tr>
            <tr>
                <td>Unusual API Calls</td>
                <td>{len([f for f in self.findings if f.get('type') == 'UNUSUAL_API_CALL'])}</td>
                <td style="color:#ffa500;">MEDIUM</td>
            </tr>
            <tr>
                <td>S3 Policy Changes</td>
                <td>{len([f for f in self.findings if f.get('type') == 'S3_POLICY_CHANGE'])}</td>
                <td style="color:#ff4444;">HIGH</td>
            </tr>
            <tr>
                <td>Root User Activity</td>
                <td>{len([f for f in self.findings if f.get('type') == 'ROOT_USER_ACTIVITY'])}</td>
                <td style="color:#ff4444;">HIGH</td>
            </tr>
            <tr>
                <td>Failed API Calls</td>
                <td>{len([f for f in self.findings if f.get('type') == 'FAILED_API_CALLS'])}</td>
                <td style="color:#ffa500;">MEDIUM</td>
            </tr>
        </table>
    </div>
    
    <div class="section">
        <h2>⚠️ Findings</h2>"""
        
        for finding in self.findings:
            sev_class = finding.get('severity', 'low').lower()
            html += f"""
        <div class="finding {sev_class}">
            <div>
                <span class="type">{finding.get('type', 'UNKNOWN')}</span>
                <span class="sev sev-{sev_class}">[{finding.get('severity', 'LOW')}]</span>
            </div>
            <div class="details">{finding.get('details', '')}</div>
            <div style="font-size:12px;color:#888;">
                User: {finding.get('user', 'Unknown')} | Source IP: {finding.get('source_ip', 'Unknown')} | Time: {finding.get('timestamp', '')}
            </div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section">
        <h2>📅 Timeline</h2>"""
        
        for event in self.timeline:
            sev_class = event.get('severity', 'low').lower()
            html += f"""
        <div class="timeline">
            <div class="event {sev_class}">
                <strong>[{event.get('type', 'UNKNOWN')}]</strong> 
                {event.get('description', '')}
                <span style="color:#888;font-size:11px;">
                    | User: {event.get('user', 'Unknown')} | IP: {event.get('source_ip', 'Unknown')}
                </span>
            </div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Cloud Threats</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Least Privilege IAM</td><td>Grant minimal permissions needed</td></tr>
            <tr><td>Multi-Factor Authentication</td><td>Require MFA for all users</td></tr>
            <tr><td>AWS Config Rules</td><td>Monitor for compliance violations</td></tr>
            <tr><td>CloudTrail Monitoring</td><td>Enable and monitor CloudTrail</td></tr>
            <tr><td>S3 Block Public Access</td><td>Prevent public bucket exposure</td></tr>
            <tr><td>Security Hub</td><td>Aggregate security findings</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by AWS CloudTrail Analyzer | 100 Ethical Hacking Projects</p>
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
        print(f"{Colors.BOLD}  CLOUDTRAIL ANALYSIS SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Total Events: {len(self.events)}{Colors.ENDC}")
        print(f"{Colors.FAIL}Findings: {len(self.findings)}{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def run(self, target):
        """Main execution"""
        self.banner()
        
        if os.path.isdir(target):
            self.load_cloudtrail_directory(target)
        elif os.path.isfile(target):
            self.load_cloudtrail_file(target)
        else:
            print(f"{Colors.FAIL}[-] Target not found: {target}{Colors.ENDC}")
            return
        
        if not self.events:
            print(f"{Colors.WARNING}[!] No events loaded{Colors.ENDC}")
            return
        
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  RUNNING DETECTIONS{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        self.detect_privilege_escalation()
        self.detect_unusual_api_calls()
        self.detect_s3_policy_changes()
        self.detect_root_user_activity()
        self.detect_failed_api_calls()
        
        self.build_timeline()
        self.generate_report()
        self.print_summary()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="AWS CloudTrail Analyzer")
    parser.add_argument("--file", help="CloudTrail JSON file")
    parser.add_argument("--dir", help="Directory of CloudTrail logs")
    parser.add_argument("--output", default="cloudtrail_report.html", help="HTML report file")
    parser.add_argument("--generate-samples", action="store_true", help="Generate sample CloudTrail logs")
    
    args = parser.parse_args()
    
    analyzer = CloudTrailAnalyzer(output_file=args.output)
    
    if args.generate_samples:
        analyzer.generate_sample_logs()
        return
    
    if not args.file and not args.dir:
        print(f"{Colors.WARNING}[!] Please specify --file or --dir{Colors.ENDC}")
        sys.exit(1)
    
    target = args.file if args.file else args.dir
    
    analyzer.run(target)

if __name__ == "__main__":
    main()
