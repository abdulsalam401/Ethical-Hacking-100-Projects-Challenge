#!/usr/bin/env python3
"""
==============================================================
  PROJECT #46 — Phishing Campaign Detector
  Automated phishing email analysis and triage
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only analyze emails you own or have permission to analyze
- This is a cybersecurity learning tool

FEATURES:
- Parse email headers (EML or raw format)
- Extract From, To, Subject, Date, Return-Path, SPF/DKIM/DMARC
- Detect phishing indicators:
  - Suspicious sender domains (typosquatting)
  - Malicious URLs (IP addresses, shortened links, suspicious TLDs)
  - Dangerous attachments (.exe, .js, .docm, .xlsm)
  - Urgency language ("urgent", "verify", "security alert")
  - SPF/DKIM/DMARC failures
- Phishing Score (0-100) and Severity
- HTML Report generation

DEFENSES AGAINST PHISHING:
1. Email authentication (SPF, DKIM, DMARC)
2. Security awareness training
3. Email filtering and sandboxing
4. Multi-factor authentication (MFA)
5. URL filtering and link protection
6. Attachment scanning and blocking
==============================================================

USAGE:
--------
  # Analyze a single EML file
  python phishing_detector.py --file phishing.eml

  # Analyze a directory of EML files
  python phishing_detector.py --dir emails/

  # With custom output
  python phishing_detector.py --file phishing.eml --output report.html

  # Generate sample emails
  python phishing_detector.py --generate-samples
==============================================================

"""

import os
import sys
import re
import json
import email
import base64
import hashlib
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse
from datetime import datetime
from pathlib import Path

try:
    from email_validator import validate_email, EmailNotValidError
    EMAIL_VALIDATOR_AVAILABLE = True
except ImportError:
    EMAIL_VALIDATOR_AVAILABLE = False
    print("[-] email-validator not installed. Run: pip install email-validator")

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    print("[-] requests not installed. Run: pip install requests")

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

# Suspicious domains for typosquatting detection
SUSPICIOUS_DOMAINS = [
    'paypal', 'google', 'microsoft', 'apple', 'amazon', 'facebook', 'twitter',
    'linkedin', 'instagram', 'netflix', 'spotify', 'dropbox', 'github',
    'gmail', 'yahoo', 'outlook', 'office', 'microsoft', 'adobe', 'bank',
    'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'capitalone'
]

# Suspicious TLDs
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.top', '.xyz', '.club', '.online', '.site', '.cc']

# Dangerous file extensions
DANGEROUS_EXTENSIONS = [
    '.exe', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.js', '.jar',
    '.docm', '.xlsm', '.pptm', '.dotm', '.xltm', '.potm', '.ppam',
    '.sldm', '.xlam', '.xla', '.xlt', '.xlm', '.xls', '.doc', '.ppt',
    '.rtf', '.wsf', '.wsc', '.wsh', '.msi', '.ps1', '.py'
]

# Urgency keywords
URGENCY_KEYWORDS = [
    'urgent', 'immediate', 'asap', 'critical', 'important', 'action required',
    'verify', 'security alert', 'account suspended', 'unauthorized access',
    'login attempt', 'password reset', 'payment failed', 'invoice attached',
    'tax refund', 'parcel delivery', 'suspicious activity', 'locked account',
    'verify your account', 'update your information', 'confirm your identity'
]

class PhishingDetector:
    def __init__(self, output_file="phishing_report.html", verbose=False):
        self.output_file = output_file
        self.verbose = verbose
        self.emails_analyzed = []
        self.results = []

    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #46 — Phishing Campaign Detector{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Automated phishing email analysis and triage{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")

        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only analyze emails you own or have permission to analyze.{Colors.ENDC}\n")

    def parse_email(self, eml_file):
        """Parse EML file and extract headers and body"""
        try:
            with open(eml_file, 'rb') as f:
                msg = BytesParser(policy=policy.default).parse(f)

            email_data = {
                'filename': os.path.basename(eml_file),
                'from': msg.get('From', ''),
                'to': msg.get('To', ''),
                'subject': msg.get('Subject', ''),
                'date': msg.get('Date', ''),
                'return_path': msg.get('Return-Path', ''),
                'reply_to': msg.get('Reply-To', ''),
                'spf': self.extract_authentication_result(msg, 'spf'),
                'dkim': self.extract_authentication_result(msg, 'dkim'),
                'dmarc': self.extract_authentication_result(msg, 'dmarc'),
                'body': self.get_email_body(msg),
                'attachments': self.get_attachments(msg),
                'urls': self.extract_urls(msg),
                'headers': dict(msg.items())
            }

            return email_data

        except Exception as e:
            print(f"{Colors.FAIL}[-] Failed to parse {eml_file}: {e}{Colors.ENDC}")
            return None

    def extract_authentication_result(self, msg, method):
        """Extract SPF/DKIM/DMARC results from headers"""
        headers = ['Authentication-Results', 'Received-SPF']
        for header in headers:
            if header in msg:
                value = msg[header]
                if method.lower() in value.lower():
                    if 'pass' in value.lower():
                        return 'PASS'
                    elif 'fail' in value.lower():
                        return 'FAIL'
                    elif 'softfail' in value.lower():
                        return 'SOFTFAIL'
                    elif 'neutral' in value.lower():
                        return 'NEUTRAL'
                    elif 'none' in value.lower():
                        return 'NONE'
        return 'UNKNOWN'

    def get_email_body(self, msg):
        """Extract plain text body from email"""
        body = ''
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                if content_type == 'text/plain':
                    try:
                        payload = part.get_payload(decode=True)
                        body = payload.decode('utf-8', errors='ignore')
                        break
                    except:
                        pass
        else:
            try:
                payload = msg.get_payload(decode=True)
                body = payload.decode('utf-8', errors='ignore')
            except:
                pass
        return body

    def get_attachments(self, msg):
        """Extract attachment names and extensions"""
        attachments = []
        for part in msg.walk():
            if part.get_content_disposition() == 'attachment':
                filename = part.get_filename()
                if filename:
                    ext = os.path.splitext(filename)[1].lower()
                    attachments.append({
                        'filename': filename,
                        'extension': ext,
                        'size': len(part.get_payload(decode=True)) if part.get_payload(decode=True) else 0
                    })
        return attachments

    def extract_urls(self, msg):
        """Extract URLs from email body and HTML parts"""
        urls = []
        body = self.get_email_body(msg)

        # Simple URL extraction
        url_pattern = r'https?://[^\s<>"\'\)]+'
        found_urls = re.findall(url_pattern, body, re.IGNORECASE)

        for url in found_urls:
            parsed = urlparse(url)
            urls.append({
                'url': url,
                'domain': parsed.netloc,
                'path': parsed.path,
                'scheme': parsed.scheme
            })

        # Also check for shortened URLs
        for url in found_urls:
            if any(short in url for short in ['bit.ly', 'tinyurl', 'goo.gl', 'ow.ly', 't.co']):
                urls.append({
                    'url': url,
                    'domain': urlparse(url).netloc,
                    'path': urlparse(url).path,
                    'scheme': urlparse(url).scheme,
                    'is_shortened': True
                })

        return urls

    def check_typosquatting(self, domain):
        """Check for typosquatting in domain"""
        if not domain:
            return False

        domain_lower = domain.lower()

        # Check against suspicious domains
        for suspicious in SUSPICIOUS_DOMAINS:
            if suspicious in domain_lower:
                # Check for common typosquatting patterns
                if domain_lower != suspicious and domain_lower != f"{suspicious}.com":
                    return True

        # Check for suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if domain_lower.endswith(tld):
                return True

        # Check for subdomain spoofing
        parts = domain_lower.split('.')
        if len(parts) > 2:
            main_domain = '.'.join(parts[-2:])
            for suspicious in SUSPICIOUS_DOMAINS:
                if suspicious in main_domain and suspicious not in parts[0]:
                    return True

        return False

    def check_phishing_score(self, email_data):
        """Calculate phishing score (0-100)"""
        score = 0
        indicators = []
        severity = 'LOW'

        # 1. Check sender domain (20 points)
        from_domain = email_data.get('from', '').split('@')[-1] if '@' in email_data.get('from', '') else ''
        if from_domain and self.check_typosquatting(from_domain):
            score += 20
            indicators.append('Suspicious sender domain (typosquatting)')

        # 2. Check SPF/DKIM/DMARC (20 points)
        if email_data.get('spf') == 'FAIL':
            score += 10
            indicators.append('SPF failure')
        if email_data.get('dkim') == 'FAIL':
            score += 5
            indicators.append('DKIM failure')
        if email_data.get('dmarc') == 'FAIL':
            score += 5
            indicators.append('DMARC failure')

        # 3. Check URLs (20 points)
        for url in email_data.get('urls', []):
            domain = url.get('domain', '')
            if self.check_typosquatting(domain):
                score += 10
                indicators.append(f'Suspicious URL domain: {domain}')
                break
            if url.get('is_shortened', False):
                score += 5
                indicators.append('Shortened URL detected')
                break
            # Check for IP address in URL
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain):
                score += 10
                indicators.append('URL contains IP address instead of domain')
                break

        # 4. Check attachments (15 points)
        for attachment in email_data.get('attachments', []):
            ext = attachment.get('extension', '')
            if ext in DANGEROUS_EXTENSIONS:
                score += 15
                indicators.append(f'Dangerous attachment: {attachment.get("filename", "unknown")}')
                break

        # 5. Check urgency language (15 points)
        body = email_data.get('body', '').lower()
        subject = email_data.get('subject', '').lower()
        combined = f"{body} {subject}"

        urgency_count = 0
        for keyword in URGENCY_KEYWORDS:
            if keyword.lower() in combined:
                urgency_count += 1

        if urgency_count >= 3:
            score += 15
            indicators.append(f'Multiple urgency keywords detected ({urgency_count})')
        elif urgency_count >= 2:
            score += 10
            indicators.append('Urgency language detected')
        elif urgency_count >= 1:
            score += 5
            indicators.append('Suspicious urgency language')

        # 6. Check reply-to mismatch (5 points)
        if email_data.get('reply_to') and email_data.get('reply_to') != email_data.get('from'):
            score += 5
            indicators.append('Reply-To differs from From address')

        # 7. Check for unusual headers (5 points)
        headers = email_data.get('headers', {})
        if 'X-Priority' in headers and headers['X-Priority'] in ['1', 'High']:
            score += 5
            indicators.append('High priority flag set')

        # Determine severity
        if score >= 70:
            severity = 'CRITICAL'
        elif score >= 50:
            severity = 'HIGH'
        elif score >= 30:
            severity = 'MEDIUM'
        else:
            severity = 'LOW'

        return {
            'score': min(score, 100),
            'severity': severity,
            'indicators': indicators
        }

    def analyze_email(self, eml_file):
        """Analyze a single email file"""
        print(f"{Colors.OKBLUE}[*] Analyzing: {eml_file}{Colors.ENDC}")

        email_data = self.parse_email(eml_file)
        if not email_data:
            return None

        # Calculate phishing score
        result = self.check_phishing_score(email_data)

        # Build analysis result
        analysis = {
            'filename': email_data['filename'],
            'from': email_data['from'],
            'to': email_data['to'],
            'subject': email_data['subject'],
            'date': email_data['date'],
            'spf': email_data['spf'],
            'dkim': email_data['dkim'],
            'dmarc': email_data['dmarc'],
            'urls': email_data['urls'],
            'attachments': email_data['attachments'],
            'score': result['score'],
            'severity': result['severity'],
            'indicators': result['indicators'],
            'detections': {
                'typosquatting': self.check_typosquatting(email_data.get('from', '').split('@')[-1] if '@' in email_data.get('from', '') else ''),
                'spf_fail': email_data['spf'] == 'FAIL',
                'dkim_fail': email_data['dkim'] == 'FAIL',
                'dmarc_fail': email_data['dmarc'] == 'FAIL',
                'has_attachments': len(email_data['attachments']) > 0,
                'has_urls': len(email_data['urls']) > 0
            }
        }

        # Print result
        severity_color = Colors.FAIL if analysis['severity'] in ['CRITICAL', 'HIGH'] else Colors.WARNING
        print(f"{severity_color}[!] Score: {analysis['score']}/100 ({analysis['severity']}){Colors.ENDC}")

        if analysis['indicators']:
            print(f"{Colors.DIM}    Indicators: {', '.join(analysis['indicators'][:3])}{Colors.ENDC}")
            if len(analysis['indicators']) > 3:
                print(f"{Colors.DIM}    ... and {len(analysis['indicators'])-3} more{Colors.ENDC}")

        print()

        return analysis

    def analyze_directory(self, dir_path):
        """Analyze all EML files in a directory"""
        print(f"{Colors.OKBLUE}[*] Scanning directory: {dir_path}{Colors.ENDC}")

        eml_files = list(Path(dir_path).glob('*.eml')) + list(Path(dir_path).glob('*.EML'))

        if not eml_files:
            print(f"{Colors.WARNING}[!] No EML files found in {dir_path}{Colors.ENDC}")
            return

        print(f"{Colors.OKGREEN}[+] Found {len(eml_files)} EML files{Colors.ENDC}\n")

        for eml_file in eml_files:
            result = self.analyze_email(str(eml_file))
            if result:
                self.results.append(result)

    def generate_sample_emails(self):
        """Generate sample phishing and legitimate emails for testing"""
        print(f"{Colors.OKBLUE}[*] Generating sample emails...{Colors.ENDC}")

        samples_dir = "sample_emails"
        os.makedirs(samples_dir, exist_ok=True)

        # Legitimate email sample
        legit_email = """From: support@paypal.com
To: user@example.com
Subject: Your PayPal account statement
Date: Mon, 15 Jan 2024 10:00:00 +0000
Return-Path: <support@paypal.com>
Authentication-Results: spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass

Dear User,

Your monthly PayPal account statement is now available.

You can view your statement by logging into your PayPal account.

Thank you for using PayPal.

Best regards,
PayPal Team
"""
        with open(f"{samples_dir}/legitimate_paypal.eml", 'w') as f:
            f.write(legit_email)

        # Phishing email sample
        phishing_email = """From: security@paypa1-secure.com
To: user@example.com
Subject: URGENT: Security Alert - Your Account Has Been Compromised
Date: Mon, 15 Jan 2024 10:00:00 +0000
Return-Path: <security@paypa1-secure.com>
Reply-To: <security-verify@paypa1-secure.com>
Authentication-Results: spf=fail smtp.mailfrom=paypa1-secure.com; dkim=fail header.d=paypa1-secure.com; dmarc=fail

Dear Valued Customer,

⚠️ URGENT SECURITY ALERT ⚠️

We have detected suspicious activity on your PayPal account.
Unauthorized login attempts were detected from an unknown IP address.

To prevent your account from being locked, you must verify your identity immediately.

Click the link below to verify your account:
https://paypa1-secure-verify.tk/account/verify?user=user@example.com

If you do not verify within 24 hours, your account will be permanently suspended.

Download the attached verification form and fill it out.
[attachment: verification_form.exe]

This is an automated security message. Please do not reply.

PayPal Security Team
"""
        with open(f"{samples_dir}/phishing_paypal.eml", 'w') as f:
            f.write(phishing_email)

        # Another phishing sample with urgency
        phishing2_email = """From: billing@amaz0n-secure.top
To: user@example.com
Subject: IMPORTANT: Your Amazon Prime Membership Will Be Cancelled
Date: Mon, 15 Jan 2024 10:00:00 +0000
Return-Path: <billing@amaz0n-secure.top>
Reply-To: <billing-verify@amaz0n-secure.top>
Authentication-Results: spf=fail smtp.mailfrom=amaz0n-secure.top; dkim=none; dmarc=fail

Dear Amazon Customer,

⚠️ IMPORTANT NOTICE ⚠️

Your Amazon Prime membership is scheduled for cancellation due to payment failure.

To keep your membership active, please update your payment information immediately:

https://amaz0n-prime-update.ga/update-payment

If you do not update your payment information within 48 hours, your membership will be cancelled.

This is a critical security matter requiring your immediate attention.

Best regards,
Amazon Billing Department
"""
        with open(f"{samples_dir}/phishing_amazon.eml", 'w') as f:
            f.write(phishing2_email)

        print(f"{Colors.OKGREEN}[+] Sample emails generated in {samples_dir}/{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Files created: legitimate_paypal.eml, phishing_paypal.eml, phishing_amazon.eml{Colors.ENDC}")

    def generate_report(self):
        """Generate HTML report"""
        print(f"\n{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")

        # Count by severity
        critical = [r for r in self.results if r['severity'] == 'CRITICAL']
        high = [r for r in self.results if r['severity'] == 'HIGH']
        medium = [r for r in self.results if r['severity'] == 'MEDIUM']
        low = [r for r in self.results if r['severity'] == 'LOW']

        total = len(self.results)
        avg_score = sum(r['score'] for r in self.results) / total if total > 0 else 0

        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Phishing Detection Report</title>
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
        .email {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .email.critical {{border-color:#ff0040;}}
        .email.high {{border-color:#ff4444;}}
        .email.medium {{border-color:#ffa500;}}
        .email.low {{border-color:#4a90d9;}}
        .email .subject {{color:#00d4ff;font-weight:bold;}}
        .email .from {{color:#ccc;}}
        .email .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .sev-low {{color:#4a90d9;}}
        .email .indicators {{font-size:12px;color:#888;}}
        .email .score {{font-size:18px;font-weight:bold;}}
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
        <h1>🎣 Phishing Detection Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Total Emails Analyzed: {total}</p>
    </div>

    <div class="section">
        <h2>📊 Summary</h2>
        <div>
            <div class="stat-box"><div class="value">{total}</div><div class="label">Emails Analyzed</div></div>
            <div class="stat-box"><div class="value">{len(critical)}</div><div class="label">Critical</div></div>
            <div class="stat-box"><div class="value">{len(high)}</div><div class="label">High</div></div>
            <div class="stat-box"><div class="value">{len(medium)}</div><div class="label">Medium</div></div>
            <div class="stat-box"><div class="value">{len(low)}</div><div class="label">Low</div></div>
            <div class="stat-box"><div class="value">{avg_score:.1f}</div><div class="label">Avg Score</div></div>
        </div>
    </div>

    <div class="section">
        <h2>📋 Analysis Results</h2>
        <table class="table">
            <tr>
                <th>From</th>
                <th>Subject</th>
                <th>Score</th>
                <th>Severity</th>
                <th>Indicators</th>
            </tr>"""

        for email in self.results:
            sev_class = email['severity'].lower()
            sev_color = {'critical': '#ff0040', 'high': '#ff4444', 'medium': '#ffa500', 'low': '#4a90d9'}.get(sev_class, '#888')

            html += f"""
            <tr>
                <td style="font-size:12px;">{email.get('from', 'Unknown')[:40]}</td>
                <td style="font-size:12px;">{email.get('subject', 'No Subject')[:40]}</td>
                <td style="font-weight:bold;color:{sev_color};">{email['score']}</td>
                <td><span style="color:{sev_color};font-weight:bold;">{email['severity']}</span></td>
                <td style="font-size:11px;color:#888;">{', '.join(email.get('indicators', [])[:3])}</td>
            </tr>"""

        html += """
        </table>
    </div>

    <div class="section">
        <h2>📧 Detailed Findings</h2>"""

        for email in self.results:
            sev_class = email['severity'].lower()
            indicators = email.get('indicators', [])
            attachments = email.get('attachments', [])
            urls = email.get('urls', [])

            html += f"""
        <div class="email {sev_class}">
            <div>
                <span class="subject">📧 {email.get('subject', 'No Subject')}</span>
                <span class="score" style="color:{'#ff0040' if sev_class in ['critical', 'high'] else '#ffa500'};">{email['score']}/100</span>
                <span class="sev sev-{sev_class}">[{email['severity']}]</span>
            </div>
            <div class="from">From: {email.get('from', 'Unknown')} | To: {email.get('to', 'Unknown')}</div>
            <div style="font-size:12px;color:#888;">SPF: {email.get('spf', 'N/A')} | DKIM: {email.get('dkim', 'N/A')} | DMARC: {email.get('dmarc', 'N/A')}</div>"""

            if indicators:
                html += """
            <div class="indicators"><strong>Indicators:</strong>"""
                for ind in indicators:
                    html += f" <span style='background:#1a1a3e;padding:2px 8px;border-radius:4px;'>{ind}</span>"
                html += "</div>"

            if attachments:
                html += '<div class="indicators"><strong>Attachments:</strong>'
                for att in attachments:
                    html += f" {att.get('filename', 'unknown')} ({att.get('extension', '')})"
                html += '</div>'

            if urls:
                html += '<div class="indicators"><strong>URLs:</strong>'
                for url in urls[:3]:
                    html += f" <span style='font-size:11px;'>{url.get('url', '')[:50]}...</span>"
                if len(urls) > 3:
                    html += f" ... and {len(urls)-3} more"
                html += '</div>'

            html += """
            <div style="margin-top:5px;font-size:12px;color:#666;">File: """ + email.get('filename', 'Unknown') + """</div>
        </div>"""

        html += """
    </div>

    <div class="section defense">
        <h3>🛡️ Defenses Against Phishing</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Email Authentication</td><td>SPF, DKIM, DMARC</td></tr>
            <tr><td>Security Awareness Training</td><td>Train users to identify phishing</td></tr>
            <tr><td>Email Filtering</td><td>Filter malicious emails</td></tr>
            <tr><td>Multi-Factor Authentication</td><td>MFA prevents credential theft</td></tr>
            <tr><td>URL Filtering</td><td>Block malicious links</td></tr>
            <tr><td>Attachment Scanning</td><td>Scan attachments for malware</td></tr>
        </table>
    </div>

    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Phishing Detector | 100 Ethical Hacking Projects</p>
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
        if not self.results:
            print(f"{Colors.WARNING}[!] No emails analyzed{Colors.ENDC}")
            return

        total = len(self.results)
        critical = len([r for r in self.results if r['severity'] == 'CRITICAL'])
        high = len([r for r in self.results if r['severity'] == 'HIGH'])
        medium = len([r for r in self.results if r['severity'] == 'MEDIUM'])
        low = len([r for r in self.results if r['severity'] == 'LOW'])
        avg_score = sum(r['score'] for r in self.results) / total

        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  PHISHING ANALYSIS SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Total Emails: {total}{Colors.ENDC}")
        print(f"{Colors.FAIL}Critical: {critical}{Colors.ENDC}")
        print(f"{Colors.FAIL}High: {high}{Colors.ENDC}")
        print(f"{Colors.WARNING}Medium: {medium}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Low: {low}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Average Score: {avg_score:.1f}/100{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")

    def run(self, target):
        """Main execution"""
        self.banner()

        if os.path.isdir(target):
            self.analyze_directory(target)
        elif os.path.isfile(target):
            result = self.analyze_email(target)
            if result:
                self.results.append(result)
        else:
            print(f"{Colors.FAIL}[-] Target not found: {target}{Colors.ENDC}")
            return

        self.generate_report()
        self.print_summary()

def main():
    import argparse

    parser = argparse.ArgumentParser(description="Phishing Campaign Detector")
    parser.add_argument("--file", help="EML file to analyze")
    parser.add_argument("--dir", help="Directory of EML files")
    parser.add_argument("--output", default="phishing_report.html", help="HTML report file")
    parser.add_argument("--generate-samples", action="store_true", help="Generate sample emails")

    args = parser.parse_args()

    detector = PhishingDetector(output_file=args.output)

    if args.generate_samples:
        detector.generate_sample_emails()
        return

    if not args.file and not args.dir:
        print(f"{Colors.WARNING}[!] Please specify --file or --dir{Colors.ENDC}")
        sys.exit(1)

    target = args.file if args.file else args.dir

    detector.run(target)

if __name__ == "__main__":
    main()
