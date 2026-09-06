#!/usr/bin/env python3
"""
==============================================================
  PROJECT #44 — Threat Hunting Dashboard
  Proactive threat detection through log analysis
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only analyze logs you own or have permission to analyze
- This is a cybersecurity learning tool

FEATURES:
- Hunt queries: brute force, C2 beaconing, suspicious processes
- Privilege escalation detection
- Timeline view of events
- Terminal dashboard (rich) and HTML report

DEFENSES AGAINST THREAT HUNTING:
1. Log obfuscation and tampering
2. Living off the land (using legitimate tools)
3. Encrypted C2 traffic
4. Timestomping
5. Process injection
6. Anti-forensics
==============================================================

USAGE:
--------
  # Basic hunt with sample data
  python hunt_dashboard.py --data sample_logs.json
  
  # With custom output
  python hunt_dashboard.py --data sample_logs.json --output report.html
  
  # Dashboard mode
  python hunt_dashboard.py --data sample_logs.json --dashboard
==============================================================

"""

import os
import sys
import json
import re
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from pathlib import Path

try:
    import pandas as pd
    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False
    print("[-] pandas not installed. Run: pip install pandas")

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.layout import Layout
    from rich.live import Live
    from rich.prompt import Prompt
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    print("[-] rich not installed. Run: pip install rich")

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

class ThreatHuntDashboard:
    def __init__(self, data_file, output_file="hunt_report.html", dashboard=False):
        self.data_file = data_file
        self.output_file = output_file
        self.dashboard_mode = dashboard
        self.df = None
        self.results = {
            'brute_force': [],
            'c2_beaconing': [],
            'suspicious_processes': [],
            'privilege_escalation': [],
            'all_events': []
        }
        self.timeline = []
        self.hunt_summary = {}
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #44 — Threat Hunting Dashboard{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Proactive threat detection through log analysis{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only analyze logs you own or have permission to analyze.{Colors.ENDC}\n")
        
        print(f"{Colors.OKGREEN}[+] Data file: {self.data_file}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Output: {self.output_file}{Colors.ENDC}\n")
    
    def load_data(self):
        """Load log data from JSON/CSV"""
        print(f"{Colors.OKBLUE}[*] Loading data...{Colors.ENDC}")
        
        if not os.path.exists(self.data_file):
            print(f"{Colors.FAIL}[-] Data file not found: {self.data_file}{Colors.ENDC}")
            return False
        
        try:
            if self.data_file.endswith('.json'):
                with open(self.data_file, 'r') as f:
                    data = json.load(f)
                self.df = pd.DataFrame(data)
            elif self.data_file.endswith('.csv'):
                self.df = pd.read_csv(self.data_file)
            else:
                print(f"{Colors.FAIL}[-] Unsupported file format{Colors.ENDC}")
                return False
            
            # Convert timestamp to datetime
            if 'timestamp' in self.df.columns:
                self.df['timestamp'] = pd.to_datetime(self.df['timestamp'])
            
            print(f"{Colors.OKGREEN}[+] Loaded {len(self.df)} events{Colors.ENDC}")
            return True
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Failed to load data: {e}{Colors.ENDC}")
            return False
    
    def generate_sample_data(self):
        """Generate sample log data for testing"""
        print(f"{Colors.OKBLUE}[*] Generating sample log data...{Colors.ENDC}")
        
        data = []
        base_time = datetime.now() - timedelta(hours=1)
        
        # Normal events
        for i in range(20):
            data.append({
                'timestamp': (base_time + timedelta(minutes=i*3)).isoformat(),
                'event_type': 'normal',
                'user': 'john.doe',
                'source_ip': '192.168.1.100',
                'process': 'explorer.exe',
                'message': 'Normal activity'
            })
        
        # Brute force events (failed logins)
        for i in range(8):
            data.append({
                'timestamp': (base_time + timedelta(minutes=i)).isoformat(),
                'event_type': 'failed_login',
                'user': 'admin',
                'source_ip': '10.0.0.50',
                'status': 'failed',
                'message': 'Failed login attempt'
            })
        
        # C2 beaconing events
        for i in range(5):
            data.append({
                'timestamp': (base_time + timedelta(minutes=i*5 + 10)).isoformat(),
                'event_type': 'outbound_connection',
                'source_ip': '192.168.1.100',
                'destination_ip': f'185.130.5.{i+1}',
                'destination_port': 4444 + i,
                'message': 'Suspicious outbound connection'
            })
        
        # Suspicious process events
        suspicious_processes = ['mimikatz.exe', 'nc.exe', 'powershell.exe -e']
        for i, proc in enumerate(suspicious_processes):
            data.append({
                'timestamp': (base_time + timedelta(minutes=i*5 + 30)).isoformat(),
                'event_type': 'process_creation',
                'user': 'admin',
                'process': proc,
                'command_line': f'C:\\Windows\\System32\\{proc}',
                'message': f'Suspicious process: {proc}'
            })
        
        # Privilege escalation events
        data.append({
            'timestamp': (base_time + timedelta(minutes=45)).isoformat(),
            'event_type': 'privilege_escalation',
            'user': 'admin',
            'privilege': 'SeDebugPrivilege',
            'message': 'SeDebugPrivilege enabled'
        })
        
        # Save sample data
        with open(self.data_file, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"{Colors.OKGREEN}[+] Sample data saved to {self.data_file}{Colors.ENDC}")
        return True
    
    def hunt_brute_force(self):
        """Hunt for brute force attacks (failed logins > 5 in 5 minutes)"""
        print(f"{Colors.OKBLUE}[*] Hunting: Brute Force Attacks...{Colors.ENDC}")
        
        if 'timestamp' not in self.df.columns:
            return
        
        # Filter failed login events
        failed_logins = self.df[
            (self.df['event_type'] == 'failed_login') | 
            (self.df['status'] == 'failed')
        ]
        
        if len(failed_logins) == 0:
            print(f"{Colors.DIM}[*] No failed logins found{Colors.ENDC}")
            return
        
        # Group by source_ip and user
        for (src_ip, user), group in failed_logins.groupby(['source_ip', 'user']):
            group = group.sort_values('timestamp')
            
            # Check for >5 failures in 5 minutes
            for i in range(len(group)):
                window = group.iloc[i:i+10]
                if len(window) >= 6:
                    time_diff = (window.iloc[-1]['timestamp'] - window.iloc[0]['timestamp']).total_seconds()
                    if time_diff <= 300:  # 5 minutes
                        self.results['brute_force'].append({
                            'source_ip': src_ip,
                            'user': user,
                            'count': len(window),
                            'time_window': f"{time_diff:.0f}s",
                            'first_attempt': window.iloc[0]['timestamp'],
                            'last_attempt': window.iloc[-1]['timestamp'],
                            'severity': 'HIGH'
                        })
                        break
        
        if self.results['brute_force']:
            print(f"{Colors.FAIL}[!] Found {len(self.results['brute_force'])} brute force attacks{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No brute force attacks found{Colors.ENDC}")
    
    def hunt_c2_beaconing(self):
        """Hunt for C2 beaconing (connections to non-standard ports)"""
        print(f"{Colors.OKBLUE}[*] Hunting: C2 Beaconing...{Colors.ENDC}")
        
        if 'destination_port' not in self.df.columns:
            return
        
        suspicious_ports = [4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337]
        
        c2_events = self.df[
            (self.df['event_type'] == 'outbound_connection') &
            (self.df['destination_port'].isin(suspicious_ports))
        ]
        
        if len(c2_events) == 0:
            print(f"{Colors.DIM}[*] No C2 beaconing detected{Colors.ENDC}")
            return
        
        # Group by source_ip and destination_ip
        for (src_ip, dst_ip), group in c2_events.groupby(['source_ip', 'destination_ip']):
            count = len(group)
            ports = group['destination_port'].unique().tolist()
            
            self.results['c2_beaconing'].append({
                'source_ip': src_ip,
                'destination_ip': dst_ip,
                'ports': ports,
                'count': count,
                'severity': 'HIGH'
            })
        
        print(f"{Colors.FAIL}[!] Found {len(self.results['c2_beaconing'])} C2 beaconing activities{Colors.ENDC}")
    
    def hunt_suspicious_processes(self):
        """Hunt for suspicious process creation"""
        print(f"{Colors.OKBLUE}[*] Hunting: Suspicious Processes...{Colors.ENDC}")
        
        if 'process' not in self.df.columns:
            return
        
        suspicious_patterns = [
            'mimikatz', 'nc.exe', 'netcat', 'ncat',
            'powershell.*-e', 'powershell.*-enc', 'cmd.*/c',
            'wmic', 'rundll32', 'regsvr32', 'mshta',
            'certutil', 'bitsadmin', 'wget', 'curl'
        ]
        
        for pattern in suspicious_patterns:
            matched = self.df[
                self.df['process'].str.contains(pattern, case=False, na=False)
            ]
            
            if len(matched) > 0:
                for _, row in matched.iterrows():
                    self.results['suspicious_processes'].append({
                        'timestamp': row.get('timestamp', 'N/A'),
                        'user': row.get('user', 'N/A'),
                        'process': row.get('process', 'N/A'),
                        'command_line': row.get('command_line', 'N/A'),
                        'pattern': pattern,
                        'severity': 'HIGH'
                    })
        
        if self.results['suspicious_processes']:
            print(f"{Colors.FAIL}[!] Found {len(self.results['suspicious_processes'])} suspicious processes{Colors.ENDC}")
        else:
            print(f"{Colors.OKGREEN}[✓] No suspicious processes found{Colors.ENDC}")
    
    def hunt_privilege_escalation(self):
        """Hunt for privilege escalation events"""
        print(f"{Colors.OKBLUE}[*] Hunting: Privilege Escalation...{Colors.ENDC}")
        
        if 'privilege' not in self.df.columns and 'event_type' not in self.df.columns:
            return
        
        # Find privilege escalation events
        priv_events = self.df[
            (self.df['event_type'] == 'privilege_escalation') |
            (self.df['privilege'] == 'SeDebugPrivilege')
        ]
        
        if len(priv_events) == 0:
            print(f"{Colors.DIM}[*] No privilege escalation events found{Colors.ENDC}")
            return
        
        for _, row in priv_events.iterrows():
            self.results['privilege_escalation'].append({
                'timestamp': row.get('timestamp', 'N/A'),
                'user': row.get('user', 'N/A'),
                'privilege': row.get('privilege', 'SeDebugPrivilege'),
                'message': row.get('message', 'Privilege escalation detected'),
                'severity': 'CRITICAL'
            })
        
        print(f"{Colors.FAIL}[!] Found {len(self.results['privilege_escalation'])} privilege escalation events{Colors.ENDC}")
    
    def build_timeline(self):
        """Build timeline of all events"""
        print(f"{Colors.OKBLUE}[*] Building timeline...{Colors.ENDC}")
        
        all_events = []
        
        # Add brute force events to timeline
        for event in self.results['brute_force']:
            all_events.append({
                'timestamp': event['first_attempt'],
                'type': 'BRUTE_FORCE',
                'description': f"Brute force from {event['source_ip']} for user {event['user']} ({event['count']} attempts)",
                'severity': 'HIGH'
            })
        
        # Add C2 events to timeline
        for event in self.results['c2_beaconing']:
            all_events.append({
                'timestamp': datetime.now(),
                'type': 'C2_BEACONING',
                'description': f"C2 beaconing from {event['source_ip']} to {event['destination_ip']}",
                'severity': 'HIGH'
            })
        
        # Add suspicious process events to timeline
        for event in self.results['suspicious_processes']:
            timestamp = event['timestamp'] if event['timestamp'] != 'N/A' else datetime.now()
            all_events.append({
                'timestamp': timestamp,
                'type': 'SUSPICIOUS_PROCESS',
                'description': f"Suspicious process: {event['process']} by {event['user']}",
                'severity': 'HIGH'
            })
        
        # Add privilege escalation events to timeline
        for event in self.results['privilege_escalation']:
            timestamp = event['timestamp'] if event['timestamp'] != 'N/A' else datetime.now()
            all_events.append({
                'timestamp': timestamp,
                'type': 'PRIVILEGE_ESCALATION',
                'description': f"Privilege escalation: {event['privilege']} by {event['user']}",
                'severity': 'CRITICAL'
            })
        
        # Sort by timestamp
        all_events.sort(key=lambda x: x['timestamp'] if x['timestamp'] != 'N/A' else datetime.now())
        self.timeline = all_events
        
        print(f"{Colors.OKGREEN}[+] Timeline built with {len(self.timeline)} events{Colors.ENDC}")
    
    def display_dashboard(self):
        """Display dashboard using Rich"""
        if not RICH_AVAILABLE:
            print(f"{Colors.WARNING}[!] Rich not available. Use HTML report instead.{Colors.ENDC}")
            return
        
        console = Console()
        
        # Header
        console.print(Panel.fit(
            "[bold cyan]🔍 Threat Hunting Dashboard[/bold cyan]\n"
            f"[dim]Total Events: {len(self.df)} | Hunts Completed: 4 | Threats Found: {self.total_threats()}[/dim]",
            border_style="cyan"
        ))
        
        # Summary Table
        summary_table = Table(title="Hunt Summary", box=box.ROUNDED)
        summary_table.add_column("Hunt Type", style="cyan")
        summary_table.add_column("Findings", style="white")
        summary_table.add_column("Severity", style="yellow")
        
        summary_table.add_row("Brute Force", str(len(self.results['brute_force'])), "HIGH")
        summary_table.add_row("C2 Beaconing", str(len(self.results['c2_beaconing'])), "HIGH")
        summary_table.add_row("Suspicious Processes", str(len(self.results['suspicious_processes'])), "HIGH")
        summary_table.add_row("Privilege Escalation", str(len(self.results['privilege_escalation'])), "CRITICAL")
        
        console.print(summary_table)
        console.print()
        
        # Timeline
        if self.timeline:
            timeline_table = Table(title="Event Timeline", box=box.ROUNDED)
            timeline_table.add_column("Time", style="dim")
            timeline_table.add_column("Type", style="cyan")
            timeline_table.add_column("Description", style="white")
            timeline_table.add_column("Severity", style="yellow")
            
            for event in self.timeline[-15:]:  # Show last 15 events
                timestamp = event['timestamp']
                if isinstance(timestamp, datetime):
                    timestamp = timestamp.strftime("%H:%M:%S")
                else:
                    timestamp = str(timestamp)
                
                severity_color = "red" if event['severity'] == 'CRITICAL' else "yellow"
                timeline_table.add_row(
                    timestamp,
                    event['type'],
                    event['description'][:60],
                    f"[{severity_color}]{event['severity']}[/{severity_color}]"
                )
            
            console.print(timeline_table)
        else:
            console.print("[yellow]No events in timeline[/yellow]")
    
    def total_threats(self):
        """Calculate total threats found"""
        return sum([
            len(self.results['brute_force']),
            len(self.results['c2_beaconing']),
            len(self.results['suspicious_processes']),
            len(self.results['privilege_escalation'])
        ])
    
    def generate_report(self):
        """Generate HTML report"""
        print(f"\n{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")
        
        total_threats = self.total_threats()
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Threat Hunting Report</title>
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
        .finding .type {{color:#00d4ff;font-weight:bold;}}
        .finding .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .finding .desc {{color:#ccc;}}
        .timeline {{background:#1a1a3e;padding:10px;border-radius:4px;margin:5px 0;}}
        .timeline .event {{padding:5px;border-left:3px solid #ffa500;margin:3px 0;}}
        .timeline .event.critical {{border-color:#ff0040;}}
        .timeline .event.high {{border-color:#ff4444;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔍 Threat Hunting Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Total Events: {len(self.df)} | Hunts: 4 | Threats Found: {total_threats}</p>
    </div>
    
    <div class="section">
        <h2>📊 Hunt Summary</h2>
        <div>
            <div class="stat-box"><div class="value">{len(self.results['brute_force'])}</div><div class="label">Brute Force</div></div>
            <div class="stat-box"><div class="value">{len(self.results['c2_beaconing'])}</div><div class="label">C2 Beaconing</div></div>
            <div class="stat-box"><div class="value">{len(self.results['suspicious_processes'])}</div><div class="label">Suspicious Processes</div></div>
            <div class="stat-box"><div class="value">{len(self.results['privilege_escalation'])}</div><div class="label">Privilege Escalation</div></div>
        </div>
    </div>
    
    <div class="section">
        <h2>⚠️ Findings</h2>"""
        
        # Add brute force findings
        for finding in self.results['brute_force']:
            html += f"""
        <div class="finding high">
            <div><span class="type">BRUTE_FORCE</span> <span class="sev sev-high">[HIGH]</span></div>
            <div class="desc">Source: {finding['source_ip']} | User: {finding['user']} | {finding['count']} attempts in {finding['time_window']}</div>
        </div>"""
        
        # Add C2 beaconing findings
        for finding in self.results['c2_beaconing']:
            html += f"""
        <div class="finding high">
            <div><span class="type">C2_BEACONING</span> <span class="sev sev-high">[HIGH]</span></div>
            <div class="desc">Source: {finding['source_ip']} → {finding['destination_ip']} (Ports: {', '.join(map(str, finding['ports']))})</div>
        </div>"""
        
        # Add suspicious process findings
        for finding in self.results['suspicious_processes']:
            html += f"""
        <div class="finding high">
            <div><span class="type">SUSPICIOUS_PROCESS</span> <span class="sev sev-high">[HIGH]</span></div>
            <div class="desc">Process: {finding['process']} | User: {finding['user']} | Pattern: {finding['pattern']}</div>
        </div>"""
        
        # Add privilege escalation findings
        for finding in self.results['privilege_escalation']:
            html += f"""
        <div class="finding critical">
            <div><span class="type">PRIVILEGE_ESCALATION</span> <span class="sev sev-critical">[CRITICAL]</span></div>
            <div class="desc">User: {finding['user']} | Privilege: {finding['privilege']}</div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section">
        <h2>📅 Timeline</h2>"""
        
        for event in self.timeline:
            sev_class = 'critical' if event['severity'] == 'CRITICAL' else 'high'
            html += f"""
        <div class="timeline">
            <div class="event {sev_class}">
                <strong>[{event['type']}]</strong> {event['description']}
                <span style="color:#888;font-size:12px;"> | Severity: {event['severity']}</span>
            </div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Threat Hunting</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Log Obfuscation</td><td>Hide malicious activity in logs</td></tr>
            <tr><td>Living off the Land</td><td>Use legitimate tools</td></tr>
            <tr><td>Encrypted C2 Traffic</td><td>Hide C2 communications</td></tr>
            <tr><td>Timestomping</td><td>Modify file timestamps</td></tr>
            <tr><td>Process Injection</td><td>Hide malicious processes</td></tr>
            <tr><td>Anti-Forensics</td><td>Prevent forensic analysis</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Threat Hunting Dashboard | 100 Ethical Hacking Projects</p>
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
        
        if not PANDAS_AVAILABLE:
            print(f"{Colors.FAIL}[-] pandas not available{Colors.ENDC}")
            return
        
        # Check if data file exists, if not generate sample data
        if not os.path.exists(self.data_file):
            print(f"{Colors.WARNING}[!] Data file not found. Generating sample data...{Colors.ENDC}")
            self.generate_sample_data()
        
        if not self.load_data():
            return
        
        # Run hunts
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  RUNNING HUNTS{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        self.hunt_brute_force()
        self.hunt_c2_beaconing()
        self.hunt_suspicious_processes()
        self.hunt_privilege_escalation()
        
        # Build timeline
        self.build_timeline()
        
        # Display dashboard or generate report
        if self.dashboard_mode and RICH_AVAILABLE:
            self.display_dashboard()
        else:
            self.generate_report()
        
        # Print summary
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  HUNT SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Total Events: {len(self.df)}{Colors.ENDC}")
        print(f"{Colors.FAIL}Total Threats: {self.total_threats()}{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Threat Hunting Dashboard")
    parser.add_argument("--data", default="sample_logs.json", help="Log data file")
    parser.add_argument("--output", default="hunt_report.html", help="HTML report file")
    parser.add_argument("--dashboard", action="store_true", help="Display dashboard")
    parser.add_argument("--generate-sample", action="store_true", help="Generate sample data")
    
    args = parser.parse_args()
    
    dashboard = ThreatHuntDashboard(
        data_file=args.data,
        output_file=args.output,
        dashboard=args.dashboard
    )
    
    if args.generate_sample:
        dashboard.generate_sample_data()
        return
    
    dashboard.run()

if __name__ == "__main__":
    main()
