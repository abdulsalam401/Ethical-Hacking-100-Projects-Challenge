#!/usr/bin/env python3
"""
==============================================================
  PROJECT #50 — Incident Response Automation Framework
  MILESTONE PROJECT: Automated IR Evidence Collection
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only run on systems you own or have permission to investigate
- This is a cybersecurity learning tool

FEATURES:
- Automated evidence collection (Linux/Windows)
- Running processes, network connections, user accounts
- Scheduled tasks, recent files, open files, login history
- Chain of custody with SHA-256 hashing
- Timestamped collection
- HTML IR report with IOCs and recommendations

DEFENSES AGAINST ANTI-FORENSICS:
1. Immutable logging
2. Memory acquisition
3. Live response tools
4. Network isolation
5. Disk imaging
6. Timeline analysis
==============================================================

USAGE:
--------
  # Collect evidence on Linux
  sudo python3 ir_framework.py --collect

  # Collect evidence with custom output
  sudo python3 ir_framework.py --collect --output-dir evidence/

  # Analyze existing evidence
  python3 ir_framework.py --analyze --output-dir evidence/

  # Generate report only
  python3 ir_framework.py --report --output-dir evidence/
==============================================================

"""

import os
import sys
import json
import hashlib
import subprocess
import platform
import shutil
import socket
import re
from datetime import datetime
from pathlib import Path
from collections import defaultdict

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

# Suspicious process names for IOC detection
SUSPICIOUS_PROCESSES = [
    'nc', 'netcat', 'ncat', 'socat', 'mimikatz', 'meterpreter',
    'msf', 'cobaltstrike', 'beacon', 'empire', 'pupy', 'sliver',
    'chisel', 'ligolo', 'frp', 'ngrok', 'xmrig', 'minerd',
    'masscan', 'nmap', 'hydra', 'medusa', 'john', 'hashcat',
    'sqlmap', 'nikto', 'dirb', 'gobuster', 'wfuzz', 'burp'
]

SUSPICIOUS_PORTS = [
    4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 12345,
    4443, 4445, 1234, 5554, 8081, 9001, 9050, 9150, 5900
]

class IRFramework:
    def __init__(self, output_dir="evidence", verbose=False):
        self.output_dir = Path(output_dir)
        self.verbose = verbose
        self.system = platform.system().lower()
        self.hostname = socket.gethostname()
        self.collection_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.evidence_dir = self.output_dir / f"evidence_{self.collection_id}"
        self.manifest = {
            'collection_id': self.collection_id,
            'hostname': self.hostname,
            'platform': self.system,
            'start_time': datetime.now().isoformat(),
            'end_time': None,
            'artifacts': [],
            'iocs': [],
            'hashes': {}
        }
        self.iocs = []
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #50 — Incident Response Automation Framework{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  MILESTONE PROJECT: Automated IR Evidence Collection{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only run on systems you own or have permission to investigate.{Colors.ENDC}\n")
        
        print(f"{Colors.OKGREEN}[+] Collection ID: {self.collection_id}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Hostname: {self.hostname}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Platform: {self.system}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Evidence directory: {self.evidence_dir}{Colors.ENDC}\n")
    
    def setup_evidence_dir(self):
        """Create evidence directory structure"""
        print(f"{Colors.OKBLUE}[*] Setting up evidence directory...{Colors.ENDC}")
        
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        
        # Create subdirectories
        subdirs = [
            'processes', 'network', 'users', 'tasks',
            'files', 'login', 'system', 'iocs'
        ]
        
        for subdir in subdirs:
            (self.evidence_dir / subdir).mkdir(exist_ok=True)
        
        print(f"{Colors.OKGREEN}[+] Evidence directory created: {self.evidence_dir}{Colors.ENDC}")
        return True
    
    def run_command(self, command, timeout=30):
        """Run a system command and return output"""
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            return result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return f"[!] Command timed out after {timeout}s"
        except Exception as e:
            return f"[!] Error: {e}"
    
    def hash_file(self, filepath):
        """Calculate SHA-256 hash of a file"""
        try:
            sha256 = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception as e:
            return f"ERROR: {e}"
    
    def hash_string(self, text):
        """Calculate SHA-256 hash of a string"""
        return hashlib.sha256(text.encode()).hexdigest()
    
    def save_artifact(self, name, content, subdir='system'):
        """Save an artifact to evidence directory with hash"""
        artifact_path = self.evidence_dir / subdir / f"{name}.txt"
        
        try:
            artifact_path.write_text(content)
            file_hash = self.hash_file(artifact_path)
            file_size = artifact_path.stat().st_size
            
            artifact_info = {
                'name': name,
                'path': str(artifact_path),
                'size': file_size,
                'sha256': file_hash,
                'timestamp': datetime.now().isoformat()
            }
            
            self.manifest['artifacts'].append(artifact_info)
            self.manifest['hashes'][str(artifact_path)] = file_hash
            
            print(f"{Colors.OKGREEN}[+] Collected: {name} ({file_size} bytes, SHA256: {file_hash[:16]}...){Colors.ENDC}")
            return True
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Failed to save {name}: {e}{Colors.ENDC}")
            return False
    
    def collect_processes(self):
        """Collect running processes"""
        print(f"\n{Colors.OKBLUE}[*] Collecting running processes...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("ps auxww")
            self.save_artifact("process_list", content, 'processes')
            
            # Detailed process info
            content = self.run_command("ps -eo pid,ppid,user,stat,start,time,cmd --sort=-%cpu | head -50")
            self.save_artifact("process_tree", content, 'processes')
            
            # Check for suspicious processes
            suspicious = []
            for proc in SUSPICIOUS_PROCESSES:
                result = self.run_command(f"ps aux | grep -i '{proc}' | grep -v grep")
                if result.strip():
                    suspicious.append(f"Process: {proc}")
                    for line in result.strip().split('\n'):
                        suspicious.append(f"  {line}")
            
            if suspicious:
                content = "SUSPICIOUS PROCESSES DETECTED\n" + "="*60 + "\n" + "\n".join(suspicious)
                self.save_artifact("suspicious_processes", content, 'iocs')
                self.iocs.append({
                    'type': 'SUSPICIOUS_PROCESS',
                    'severity': 'HIGH',
                    'description': f"Found {len(suspicious)} suspicious process indicators"
                })
        
        elif self.system == 'windows':
            content = self.run_command("tasklist /v")
            self.save_artifact("process_list", content, 'processes')
            
            content = self.run_command("wmic process get name,processid,parentprocessid,commandline")
            self.save_artifact("process_details", content, 'processes')
        
        return True
    
    def collect_network(self):
        """Collect network connections"""
        print(f"\n{Colors.OKBLUE}[*] Collecting network connections...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("ss -tulpn")
            self.save_artifact("network_connections", content, 'network')
            
            content = self.run_command("netstat -an")
            self.save_artifact("netstat", content, 'network')
            
            content = self.run_command("ip addr show")
            self.save_artifact("network_interfaces", content, 'network')
            
            content = self.run_command("ip route show")
            self.save_artifact("routing_table", content, 'network')
            
            content = self.run_command("arp -a")
            self.save_artifact("arp_cache", content, 'network')
            
            # Check for suspicious ports
            suspicious = []
            for port in SUSPICIOUS_PORTS:
                result = self.run_command(f"ss -tulpn | grep ':{port} '")
                if result.strip():
                    suspicious.append(f"Port {port}: {result.strip()}")
            
            if suspicious:
                content = "SUSPICIOUS PORTS DETECTED\n" + "="*60 + "\n" + "\n".join(suspicious)
                self.save_artifact("suspicious_ports", content, 'iocs')
                self.iocs.append({
                    'type': 'SUSPICIOUS_PORT',
                    'severity': 'HIGH',
                    'description': f"Found {len(suspicious)} suspicious ports listening"
                })
        
        elif self.system == 'windows':
            content = self.run_command("netstat -ano")
            self.save_artifact("network_connections", content, 'network')
            
            content = self.run_command("ipconfig /all")
            self.save_artifact("network_interfaces", content, 'network')
        
        return True
    
    def collect_users(self):
        """Collect user account information"""
        print(f"\n{Colors.OKBLUE}[*] Collecting user accounts...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("cat /etc/passwd")
            self.save_artifact("users", content, 'users')
            
            content = self.run_command("cat /etc/shadow")
            self.save_artifact("shadow", content, 'users')
            
            content = self.run_command("cat /etc/group")
            self.save_artifact("groups", content, 'users')
            
            content = self.run_command("who")
            self.save_artifact("logged_in_users", content, 'users')
            
            # Check for UID 0 accounts (root equivalent)
            result = self.run_command("awk -F: '$3==0 {print $1}' /etc/passwd")
            if result.strip() and result.strip() != "root":
                self.iocs.append({
                    'type': 'UID_ZERO_ACCOUNT',
                    'severity': 'CRITICAL',
                    'description': f"Non-root UID 0 account(s) found: {result.strip()}"
                })
        
        elif self.system == 'windows':
            content = self.run_command("net user")
            self.save_artifact("users", content, 'users')
            
            content = self.run_command("net localgroup administrators")
            self.save_artifact("administrators", content, 'users')
        
        return True
    
    def collect_tasks(self):
        """Collect scheduled tasks"""
        print(f"\n{Colors.OKBLUE}[*] Collecting scheduled tasks...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("crontab -l")
            self.save_artifact("user_crontab", content, 'tasks')
            
            content = self.run_command("ls -la /etc/cron*")
            self.save_artifact("system_cron", content, 'tasks')
            
            content = self.run_command("cat /etc/crontab")
            self.save_artifact("etc_crontab", content, 'tasks')
            
            content = self.run_command("ls -la /etc/cron.d/")
            self.save_artifact("cron_d", content, 'tasks')
            
            content = self.run_command("systemctl list-timers --all")
            self.save_artifact("systemd_timers", content, 'tasks')
        
        elif self.system == 'windows':
            content = self.run_command("schtasks /query /fo LIST /v")
            self.save_artifact("scheduled_tasks", content, 'tasks')
        
        return True
    
    def collect_recent_files(self):
        """Collect recently modified files"""
        print(f"\n{Colors.OKBLUE}[*] Collecting recent files...{Colors.ENDC}")
        
        if self.system == 'linux':
            # Files modified in last 24 hours
            content = self.run_command("find / -type f -mtime -1 -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | head -100")
            self.save_artifact("recent_files", content, 'files')
            
            # Files in /tmp
            content = self.run_command("ls -la /tmp/")
            self.save_artifact("tmp_files", content, 'files')
            
            content = self.run_command("ls -la /var/tmp/")
            self.save_artifact("var_tmp_files", content, 'files')
            
            # SUID binaries
            content = self.run_command("find / -perm -4000 -type f 2>/dev/null")
            self.save_artifact("suid_binaries", content, 'files')
        
        elif self.system == 'windows':
            content = self.run_command("dir /o-d /a /s C:\\Users\\*\\AppData\\Local\\Temp")
            self.save_artifact("recent_temp_files", content, 'files')
        
        return True
    
    def collect_open_files(self):
        """Collect open files"""
        print(f"\n{Colors.OKBLUE}[*] Collecting open files...{Colors.ENDC}")
        
        if self.system == 'linux':
            if shutil.which('lsof'):
                content = self.run_command("lsof -i -P -n | head -100")
                self.save_artifact("open_network_files", content, 'files')
                
                content = self.run_command("lsof / | head -50")
                self.save_artifact("open_files", content, 'files')
            else:
                self.save_artifact("lsof_unavailable", "lsof not installed", 'files')
        
        elif self.system == 'windows':
            content = self.run_command("openfiles /query")
            self.save_artifact("open_files", content, 'files')
        
        return True
    
    def collect_login_history(self):
        """Collect login history"""
        print(f"\n{Colors.OKBLUE}[*] Collecting login history...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("last -100")
            self.save_artifact("login_history", content, 'login')
            
            content = self.run_command("lastlog")
            self.save_artifact("lastlog", content, 'login')
            
            content = self.run_command("lastb -100")
            self.save_artifact("failed_logins", content, 'login')
            
            # Check for failed login attempts
            result = self.run_command("lastb -100 | grep -c 'still logged in'")
            try:
                count = int(result.strip()) if result.strip().isdigit() else 0
                if count > 10:
                    self.iocs.append({
                        'type': 'BRUTE_FORCE_ATTEMPTS',
                        'severity': 'HIGH',
                        'description': f"High number of failed login attempts: {count}"
                    })
            except:
                pass
        
        elif self.system == 'windows':
            content = self.run_command("wevtutil qe Security /c:50 /rd:true /f:text")
            self.save_artifact("security_events", content, 'login')
        
        return True
    
    def collect_system_info(self):
        """Collect system information"""
        print(f"\n{Colors.OKBLUE}[*] Collecting system information...{Colors.ENDC}")
        
        if self.system == 'linux':
            content = self.run_command("uname -a")
            self.save_artifact("kernel_info", content, 'system')
            
            content = self.run_command("cat /etc/os-release")
            self.save_artifact("os_info", content, 'system')
            
            content = self.run_command("uptime")
            self.save_artifact("uptime", content, 'system')
            
            content = self.run_command("df -h")
            self.save_artifact("disk_usage", content, 'system')
            
            content = self.run_command("free -h")
            self.save_artifact("memory_info", content, 'system')
            
            content = self.run_command("lsmod")
            self.save_artifact("kernel_modules", content, 'system')
            
            content = self.run_command("mount")
            self.save_artifact("mounts", content, 'system')
        
        elif self.system == 'windows':
            content = self.run_command("systeminfo")
            self.save_artifact("system_info", content, 'system')
        
        return True
    
    def save_manifest(self):
        """Save the chain of custody manifest"""
        self.manifest['end_time'] = datetime.now().isoformat()
        manifest_path = self.evidence_dir / "manifest.json"
        
        with open(manifest_path, 'w') as f:
            json.dump(self.manifest, f, indent=2)
        
        # Also save manifest hash
        manifest_hash = self.hash_file(manifest_path)
        hash_file = self.evidence_dir / "manifest.sha256"
        hash_file.write_text(f"{manifest_hash}  manifest.json\n")
        
        print(f"\n{Colors.OKGREEN}[+] Manifest saved: {manifest_path}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Manifest SHA-256: {manifest_hash}{Colors.ENDC}")
        
        return manifest_path
    
    def generate_ioc_summary(self):
        """Generate IOC summary"""
        print(f"\n{Colors.OKBLUE}[*] Generating IOC summary...{Colors.ENDC}")
        
        ioc_summary = {
            'collection_id': self.collection_id,
            'hostname': self.hostname,
            'iocs': self.iocs,
            'total_iocs': len(self.iocs)
        }
        
        ioc_path = self.evidence_dir / 'iocs' / 'ioc_summary.json'
        with open(ioc_path, 'w') as f:
            json.dump(ioc_summary, f, indent=2)
        
        ioc_hash = self.hash_file(ioc_path)
        self.manifest['hashes'][str(ioc_path)] = ioc_hash
        
        print(f"{Colors.OKGREEN}[+] IOC summary saved: {ioc_path}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Total IOCs: {len(self.iocs)}{Colors.ENDC}")
        
        return ioc_summary
    
    def generate_report(self):
        """Generate HTML IR report"""
        print(f"\n{Colors.OKBLUE}[*] Generating IR report...{Colors.ENDC}")
        
        # Count artifacts by category
        categories = defaultdict(int)
        for artifact in self.manifest['artifacts']:
            parts = Path(artifact['path']).parts
            for part in parts:
                if part in ['processes', 'network', 'users', 'tasks', 'files', 'login', 'system', 'iocs']:
                    categories[part] += 1
                    break
        
        # Count IOCs by severity
        critical_iocs = [i for i in self.iocs if i.get('severity') == 'CRITICAL']
        high_iocs = [i for i in self.iocs if i.get('severity') == 'HIGH']
        medium_iocs = [i for i in self.iocs if i.get('severity') == 'MEDIUM']
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Incident Response Report</title>
    <style>
        body {{font-family:'Segoe UI',sans-serif;background:#1a1a2e;color:#e0e0e0;padding:20px;}}
        .container {{max-width:1200px;margin:0 auto;}}
        .header {{background:linear-gradient(135deg,#16213e,#0f3460);padding:30px;border-radius:10px;margin-bottom:20px;}}
        .header h1 {{color:#00d4ff;}}
        .header .warning {{color:#ff4444;font-weight:bold;}}
        .section {{background:#2d2d44;padding:20px;border-radius:10px;margin:15px 0;}}
        .section h2 {{color:#00d4ff;border-bottom:1px solid #3d3d5a;padding-bottom:10px;}}
        .stats {{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:15px;margin:20px 0;}}
        .stat-card {{background:#2d2d44;padding:20px;border-radius:10px;text-align:center;}}
        .stat-card .number {{font-size:32px;font-weight:bold;color:#00d4ff;}}
        .stat-card .label {{color:#888;font-size:12px;margin-top:5px;}}
        .stat-card.critical .number {{color:#ff0040;}}
        .stat-card.high .number {{color:#ff4444;}}
        .stat-card.medium .number {{color:#ffa500;}}
        .stat-card.good .number {{color:#00ff88;}}
        .artifact {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #00d4ff;}}
        .artifact .name {{color:#00d4ff;font-weight:bold;}}
        .artifact .hash {{font-family:monospace;font-size:11px;color:#888;word-break:break-all;}}
        .ioc {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .ioc.critical {{border-color:#ff0040;}}
        .ioc.high {{border-color:#ff4444;}}
        .ioc.medium {{border-color:#ffa500;}}
        .ioc .type {{color:#00d4ff;font-weight:bold;}}
        .ioc .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .table {{width:100%;border-collapse:collapse;}}
        .table th {{color:#00d4ff;text-align:left;padding:10px;border-bottom:1px solid #3d3d5a;}}
        .table td {{padding:10px;border-bottom:1px solid #2d2d44;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
        .recommendation {{background:#1a1a3e;padding:10px;margin:5px 0;border-radius:4px;border-left:3px solid #ffa500;}}
        .recommendation.contain {{border-color:#ff4444;}}
        .recommendation.eradicate {{border-color:#ffa500;}}
        .recommendation.recover {{border-color:#00ff88;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🚨 Incident Response Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Collection ID: {self.collection_id}</p>
        <p>Hostname: {self.hostname} | Platform: {self.system}</p>
        <p>Collection Time: {self.manifest['start_time']}</p>
        <p>Total Artifacts: {len(self.manifest['artifacts'])} | Total IOCs: {len(self.iocs)}</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <div class="number">{len(self.manifest['artifacts'])}</div>
            <div class="label">Artifacts Collected</div>
        </div>
        <div class="stat-card critical">
            <div class="number">{len(critical_iocs)}</div>
            <div class="label">Critical IOCs</div>
        </div>
        <div class="stat-card high">
            <div class="number">{len(high_iocs)}</div>
            <div class="label">High IOCs</div>
        </div>
        <div class="stat-card medium">
            <div class="number">{len(medium_iocs)}</div>
            <div class="label">Medium IOCs</div>
        </div>
    </div>
    
    <div class="section">
        <h2>📁 Evidence Collection Summary</h2>
        <table class="table">
            <tr>
                <th>Category</th>
                <th>Artifacts</th>
            </tr>"""
        
        for category, count in sorted(categories.items()):
            html += f"""
            <tr>
                <td>{category.title()}</td>
                <td>{count}</td>
            </tr>"""
        
        html += """
        </table>
    </div>
    
    <div class="section">
        <h2>⚠️ Indicators of Compromise (IOCs)</h2>"""
        
        if not self.iocs:
            html += '<p style="color:#00ff88;">✅ No IOCs detected</p>'
        else:
            for ioc in self.iocs:
                sev_class = ioc.get('severity', 'low').lower()
                html += f"""
        <div class="ioc {sev_class}">
            <div>
                <span class="type">{ioc.get('type', 'UNKNOWN')}</span>
                <span class="sev sev-{sev_class}">[{ioc.get('severity', 'LOW')}]</span>
            </div>
            <div style="color:#ccc;">{ioc.get('description', '')}</div>
        </div>"""
        
        html += """
    </div>
    
    <div class="section">
        <h2>🔐 Chain of Custody (SHA-256 Hashes)</h2>
        <table class="table">
            <tr>
                <th>Artifact</th>
                <th>SHA-256 Hash</th>
            </tr>"""
        
        for artifact in self.manifest['artifacts'][:30]:
            artifact_name = Path(artifact['path']).name
            html += f"""
            <tr>
                <td>{artifact_name}</td>
                <td class="hash">{artifact['sha256'][:32]}...</td>
            </tr>"""
        
        if len(self.manifest['artifacts']) > 30:
            html += f"""
            <tr>
                <td colspan="2" style="color:#888;">... and {len(self.manifest['artifacts'])-30} more artifacts</td>
            </tr>"""
        
        html += """
        </table>
    </div>
    
    <div class="section">
        <h2>📋 Recommended Actions</h2>
        
        <h3 style="color:#ff4444;">1. Containment</h3>
        <div class="recommendation contain">
            <strong>Isolate the host</strong> from the network immediately to prevent lateral movement
        </div>
        <div class="recommendation contain">
            <strong>Disable compromised accounts</strong> and reset credentials
        </div>
        <div class="recommendation contain">
            <strong>Block malicious IPs</strong> at the firewall level
        </div>
        
        <h3 style="color:#ffa500;">2. Eradication</h3>
        <div class="recommendation eradicate">
            <strong>Remove malware</strong> and unauthorized software
        </div>
        <div class="recommendation eradicate">
            <strong>Patch vulnerabilities</strong> that allowed the compromise
        </div>
        <div class="recommendation eradicate">
            <strong>Remove persistence mechanisms</strong> (scheduled tasks, cron jobs, services)
        </div>
        
        <h3 style="color:#00ff88;">3. Recovery</h3>
        <div class="recommendation recover">
            <strong>Restore from clean backups</strong> if necessary
        </div>
        <div class="recommendation recover">
            <strong>Monitor for reinfection</strong> with enhanced logging
        </div>
        <div class="recommendation recover">
            <strong>Conduct post-incident review</strong> to improve defenses
        </div>
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Anti-Forensics</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Immutable Logging</td><td>Ship logs to remote, append-only storage</td></tr>
            <tr><td>Memory Acquisition</td><td>Capture RAM before shutdown</td></tr>
            <tr><td>Live Response Tools</td><td>Use trusted, statically-linked binaries</td></tr>
            <tr><td>Network Isolation</td><td>Prevent attacker remote access during IR</td></tr>
            <tr><td>Disk Imaging</td><td>Create forensic images before remediation</td></tr>
            <tr><td>Timeline Analysis</td><td>Correlate events across multiple sources</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by IR Framework | 100 Ethical Hacking Projects</p>
        <p>⚠️ For Educational Purposes Only ⚠️</p>
    </div>
</div>
</body>
</html>"""
        
        report_path = self.evidence_dir / "ir_report.html"
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        report_hash = self.hash_file(report_path)
        self.manifest['hashes'][str(report_path)] = report_hash
        
        print(f"{Colors.OKGREEN}[+] IR report saved: {report_path}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Report SHA-256: {report_hash}{Colors.ENDC}")
        
        return report_path
    
    def collect_all(self):
        """Run all evidence collection modules"""
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  STARTING EVIDENCE COLLECTION{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        
        self.setup_evidence_dir()
        
        self.collect_system_info()
        self.collect_processes()
        self.collect_network()
        self.collect_users()
        self.collect_tasks()
        self.collect_recent_files()
        self.collect_open_files()
        self.collect_login_history()
        
        self.save_manifest()
        self.generate_ioc_summary()
        self.generate_report()
    
    def print_summary(self):
        """Print collection summary"""
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  COLLECTION SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Collection ID: {self.collection_id}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Hostname: {self.hostname}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Platform: {self.system}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Artifacts Collected: {len(self.manifest['artifacts'])}{Colors.ENDC}")
        print(f"{Colors.FAIL}IOCs Found: {len(self.iocs)}{Colors.ENDC}")
        
        if self.iocs:
            print(f"\n{Colors.BOLD}IOC Summary:{Colors.ENDC}")
            for ioc in self.iocs:
                sev_color = Colors.FAIL if ioc.get('severity') in ['CRITICAL', 'HIGH'] else Colors.WARNING
                print(f"  {sev_color}[{ioc.get('severity', 'LOW')}]{Colors.ENDC} {ioc.get('type', 'UNKNOWN')}: {ioc.get('description', '')[:60]}")
        
        print(f"\n{Colors.OKGREEN}Evidence Directory: {self.evidence_dir}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}IR Report: {self.evidence_dir / 'ir_report.html'}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Manifest: {self.evidence_dir / 'manifest.json'}{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def run(self):
        """Main execution"""
        self.banner()
        
        # Check for root/admin privileges
        if self.system == 'linux' and os.geteuid() != 0:
            print(f"{Colors.WARNING}[!] Running without root privileges. Some evidence may be inaccessible.{Colors.ENDC}")
            print(f"{Colors.DIM}[*] For complete collection, run with: sudo python3 ir_framework.py --collect{Colors.ENDC}\n")
        
        self.collect_all()
        self.print_summary()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Incident Response Automation Framework")
    parser.add_argument("--collect", action="store_true", help="Collect evidence")
    parser.add_argument("--output-dir", default="evidence", help="Evidence output directory")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    framework = IRFramework(output_dir=args.output_dir, verbose=args.verbose)
    
    if args.collect:
        framework.run()
    else:
        print(f"{Colors.WARNING}[!] Use --collect to start evidence collection{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Example: sudo python3 ir_framework.py --collect{Colors.ENDC}")

if __name__ == "__main__":
    main()
