#!/usr/bin/env python3
"""
==============================================================
  PROJECT #43 — SIEM Detection Rules — Sigma Rule Engine
  Parses Sigma rules and applies them to log data
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only analyze logs you own or have permission to analyze
- This is a cybersecurity learning tool

FEATURES:
- Parse Sigma rules (YAML format)
- Apply rules to log data (Windows Event Logs, Syslog)
- Generate alerts with severity and MITRE ATT&CK mappings
- HTML report generation

DEFENSES AGAINST DETECTION RULES:
1. Log obfuscation
2. Living off the land (using legitimate tools)
3. Encrypted traffic
4. Timestomping
5. Log tampering
6. Anti-forensics
==============================================================

USAGE:
--------
  # Scan with rules directory
  python sigma_engine.py --rules rules/ --logs logs/sample_logs.txt
  
  # With custom output
  python sigma_engine.py --rules rules/ --logs logs/sample_logs.txt --output report.html
  
  # Verbose output
  python sigma_engine.py --rules rules/ --logs logs/sample_logs.txt --verbose
==============================================================

"""

import os
import sys
import re
import json
import yaml
from datetime import datetime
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

class SigmaEngine:
    def __init__(self, rules_dir, log_file, output_file="sigma_report.html", verbose=False):
        self.rules_dir = rules_dir
        self.log_file = log_file
        self.output_file = output_file
        self.verbose = verbose
        self.rules = []
        self.logs = []
        self.alerts = []
        self.total_logs = 0
        self.total_alerts = 0
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #43 — SIEM Detection Rules — Sigma Rule Engine{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Parsing Sigma rules and detecting threats in logs{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only analyze logs you own or have permission to analyze.{Colors.ENDC}\n")
        
        print(f"{Colors.OKGREEN}[+] Rules directory: {self.rules_dir}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Log file: {self.log_file}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Output: {self.output_file}{Colors.ENDC}\n")
    
    def load_rules(self):
        """Load all YAML rules from rules directory"""
        print(f"{Colors.OKBLUE}[*] Loading Sigma rules...{Colors.ENDC}")
        
        if not os.path.exists(self.rules_dir):
            print(f"{Colors.FAIL}[-] Rules directory not found: {self.rules_dir}{Colors.ENDC}")
            return False
        
        for file in os.listdir(self.rules_dir):
            if file.endswith('.yml') or file.endswith('.yaml'):
                filepath = os.path.join(self.rules_dir, file)
                try:
                    with open(filepath, 'r') as f:
                        rule = yaml.safe_load(f)
                        if rule:
                            self.rules.append(rule)
                            print(f"{Colors.OKGREEN}[+] Loaded: {rule.get('title', file)}{Colors.ENDC}")
                except Exception as e:
                    print(f"{Colors.FAIL}[-] Failed to load {file}: {e}{Colors.ENDC}")
        
        print(f"{Colors.OKGREEN}[+] Loaded {len(self.rules)} rules{Colors.ENDC}")
        return True
    
    def load_logs(self):
        """Load log file"""
        print(f"\n{Colors.OKBLUE}[*] Loading logs...{Colors.ENDC}")
        
        if not os.path.exists(self.log_file):
            print(f"{Colors.FAIL}[-] Log file not found: {self.log_file}{Colors.ENDC}")
            return False
        
        with open(self.log_file, 'r') as f:
            lines = f.readlines()
            
        for line in lines:
            log_entry = self.parse_log_line(line.strip())
            if log_entry:
                self.logs.append(log_entry)
        
        self.total_logs = len(self.logs)
        print(f"{Colors.OKGREEN}[+] Loaded {len(self.logs)} log entries{Colors.ENDC}")
        return True
    
    def parse_log_line(self, line):
        """Parse a log line into structured data"""
        # Simple parser for sample logs
        log_entry = {}
        
        # Try to parse as key=value pairs
        parts = line.split()
        for part in parts:
            if '=' in part:
                key, value = part.split('=', 1)
                log_entry[key] = value
        
        # Try to extract timestamp
        timestamp_match = re.search(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', line)
        if timestamp_match:
            log_entry['timestamp'] = timestamp_match.group(1)
        
        # If no key=value pairs, store raw
        if not log_entry:
            log_entry = {'raw': line}
        
        return log_entry
    
    def evaluate_rule_condition(self, rule, log_entry):
        """Evaluate if a rule matches a log entry"""
        detection = rule.get('detection', {})
        condition = detection.get('condition', 'selection')
        
        # Simple condition evaluation
        if 'selection' in detection:
            selection = detection['selection']
            
            # Check if all selection criteria match
            for key, value in selection.items():
                # Handle EventID
                if key == 'EventID':
                    if str(log_entry.get('EventID', '')) != str(value):
                        return False
                # Handle Status
                elif key == 'Status':
                    if str(log_entry.get('Status', '')) != str(value):
                        return False
                # Handle ScriptBlockText
                elif key == 'ScriptBlockText':
                    log_text = log_entry.get('ScriptBlockText', '')
                    if isinstance(value, list):
                        found = False
                        for pattern in value:
                            if pattern.lower() in log_text.lower():
                                found = True
                                break
                        if not found:
                            return False
                    else:
                        if value.lower() not in log_text.lower():
                            return False
                # Handle other fields
                else:
                    log_value = log_entry.get(key, '')
                    if isinstance(value, list):
                        if str(log_value) not in [str(v) for v in value]:
                            return False
                    else:
                        if str(log_value) != str(value):
                            return False
            return True
        
        return False
    
    def apply_rules(self):
        """Apply rules to logs and generate alerts"""
        print(f"\n{Colors.OKBLUE}[*] Applying rules to logs...{Colors.ENDC}")
        
        for log_entry in self.logs:
            for rule in self.rules:
                try:
                    if self.evaluate_rule_condition(rule, log_entry):
                        alert = {
                            'rule': rule.get('title', 'Unknown Rule'),
                            'rule_id': rule.get('id', 'Unknown'),
                            'severity': rule.get('level', 'unknown'),
                            'description': rule.get('description', 'No description'),
                            'mitre': rule.get('mitre', {}),
                            'tags': rule.get('tags', []),
                            'log_entry': log_entry,
                            'timestamp': log_entry.get('timestamp', datetime.now().isoformat()),
                            'references': rule.get('references', [])
                        }
                        self.alerts.append(alert)
                        self.total_alerts += 1
                        
                        severity_color = Colors.FAIL if alert['severity'] in ['critical', 'high'] else Colors.WARNING
                        print(f"{severity_color}[!] Alert: {alert['rule']} ({alert['severity']}){Colors.ENDC}")
                        
                except Exception as e:
                    if self.verbose:
                        print(f"{Colors.FAIL}[-] Error applying rule: {e}{Colors.ENDC}")
        
        print(f"\n{Colors.OKGREEN}[+] Scan complete!{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Total logs: {self.total_logs}{Colors.ENDC}")
        print(f"{Colors.FAIL}[+] Alerts generated: {self.total_alerts}{Colors.ENDC}")
    
    def generate_report(self):
        """Generate HTML report"""
        print(f"\n{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")
        
        # Count by severity
        critical = [a for a in self.alerts if a['severity'] == 'critical']
        high = [a for a in self.alerts if a['severity'] == 'high']
        medium = [a for a in self.alerts if a['severity'] == 'medium']
        low = [a for a in self.alerts if a['severity'] == 'low']
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Sigma Rule Engine Report</title>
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
        .alert {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .alert.critical {{border-color:#ff0040;}}
        .alert.high {{border-color:#ff4444;}}
        .alert.medium {{border-color:#ffa500;}}
        .alert.low {{border-color:#4a90d9;}}
        .alert .rule {{color:#00d4ff;font-weight:bold;}}
        .alert .severity {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .sev-low {{color:#4a90d9;}}
        .alert .mitre {{color:#888;font-size:12px;}}
        .alert .log {{font-size:12px;color:#ccc;font-family:monospace;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔍 Sigma Rule Engine Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Rules: {len(self.rules)} | Logs: {self.total_logs} | Alerts: {self.total_alerts}</p>
    </div>
    
    <div class="section">
        <h2>📊 Summary</h2>
        <div>
            <div class="stat-box"><div class="value">{len(self.rules)}</div><div class="label">Rules</div></div>
            <div class="stat-box"><div class="value">{self.total_logs}</div><div class="label">Logs</div></div>
            <div class="stat-box"><div class="value">{self.total_alerts}</div><div class="label">Alerts</div></div>
            <div class="stat-box"><div class="value">{len(critical)}</div><div class="label">Critical</div></div>
            <div class="stat-box"><div class="value">{len(high)}</div><div class="label">High</div></div>
        </div>
    </div>
    
    <div class="section">
        <h2>⚠️ Alerts</h2>"""
        
        if not self.alerts:
            html += '<p style="color:#00ff88;">✅ No alerts generated</p>'
        else:
            for alert in self.alerts:
                sev = alert['severity']
                sev_class = 'critical' if sev == 'critical' else 'high' if sev == 'high' else 'medium' if sev == 'medium' else 'low'
                mitre = alert.get('mitre', {})
                mitre_text = f"{mitre.get('tactic', '')} - {mitre.get('technique', '')} ({mitre.get('technique_id', '')})"
                
                html += f"""
        <div class="alert {sev_class}">
            <div>
                <span class="rule">🎯 {alert['rule']}</span>
                <span class="severity sev-{sev_class}">[{alert['severity'].upper()}]</span>
            </div>
            <div class="mitre">🔗 MITRE: {mitre_text if mitre_text else 'N/A'}</div>
            <div class="log">📋 {alert['log_entry']}</div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Detection Rules</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Log Obfuscation</td><td>Hide malicious activity in logs</td></tr>
            <tr><td>Living off the Land</td><td>Use legitimate tools</td></tr>
            <tr><td>Encrypted Traffic</td><td>Hide network communications</td></tr>
            <tr><td>Timestomping</td><td>Modify file timestamps</td></tr>
            <tr><td>Log Tampering</td><td>Delete or modify logs</td></tr>
            <tr><td>Anti-Forensics</td><td>Prevent forensic analysis</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Sigma Rule Engine | 100 Ethical Hacking Projects</p>
        <p>⚠️ For Educational Purposes Only ⚠️</p>
    </div>
</div>
</body>
</html>"""
        
        with open(self.output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"{Colors.OKGREEN}[+] Report saved to {self.output_file}{Colors.ENDC}")
    
    def run(self):
        """Main execution"""
        self.banner()
        
        if not self.load_rules():
            return
        
        if not self.load_logs():
            return
        
        self.apply_rules()
        self.generate_report()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Sigma Rule Engine")
    parser.add_argument("--rules", required=True, help="Rules directory")
    parser.add_argument("--logs", required=True, help="Log file")
    parser.add_argument("--output", default="sigma_report.html", help="HTML report file")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    engine = SigmaEngine(
        rules_dir=args.rules,
        log_file=args.logs,
        output_file=args.output,
        verbose=args.verbose
    )
    
    engine.run()

if __name__ == "__main__":
    main()