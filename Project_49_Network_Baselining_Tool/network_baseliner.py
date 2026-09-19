#!/usr/bin/env python3
"""
==============================================================
  PROJECT #49 — Network Baselining Tool
  Anomaly detection through network traffic baseline comparison
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only analyze traffic you own or have permission to analyze
- This is a cybersecurity learning tool

FEATURES:
- Establish baseline of normal network traffic
- Detect anomalies: new protocols, unusual ports, traffic spikes, new IPs
- HTML report with baseline statistics and anomaly alerts

DEFENSES AGAINST NETWORK ANOMALIES:
1. Network segmentation
2. IDS/IPS deployment
3. Traffic encryption
4. Regular baselining
5. Anomaly detection tuning
6. Threat intelligence integration
==============================================================

USAGE:
--------
  # Generate sample data
  python network_baseliner.py --generate-samples
  
  # Establish baseline and detect anomalies
  python network_baseliner.py --baseline baseline.json --current current.json
  
  # With custom output
  python network_baseliner.py --baseline baseline.json --current current.json --output report.html
==============================================================

"""

import os
import sys
import json
import csv
import math
from datetime import datetime, timedelta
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

class NetworkBaseliner:
    def __init__(self, output_file="baseline_report.html", verbose=False):
        self.output_file = output_file
        self.verbose = verbose
        self.baseline = {
            'protocols': Counter(),
            'source_ips': Counter(),
            'destination_ips': Counter(),
            'ports': Counter(),
            'connections': Counter(),
            'total_packets': 0,
            'total_bytes': 0,
            'time_range': {'start': None, 'end': None}
        }
        self.current = {
            'protocols': Counter(),
            'source_ips': Counter(),
            'destination_ips': Counter(),
            'ports': Counter(),
            'connections': Counter(),
            'total_packets': 0,
            'total_bytes': 0,
            'time_range': {'start': None, 'end': None}
        }
        self.anomalies = []
        self.timeline = []
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #49 — Network Baselining Tool{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Anomaly detection through traffic baseline comparison{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only analyze traffic you own or have permission to analyze.{Colors.ENDC}\n")
    
    def generate_sample_data(self):
        """Generate sample network traffic data (baseline and current)"""
        print(f"{Colors.OKBLUE}[*] Generating sample network traffic data...{Colors.ENDC}")
        
        samples_dir = "sample_traffic_data"
        os.makedirs(samples_dir, exist_ok=True)
        
        # ===== BASELINE DATA (Normal traffic) =====
        baseline_events = []
        base_time = datetime.now() - timedelta(hours=24)
        
        normal_ips = ['192.168.1.10', '192.168.1.20', '192.168.1.30', '192.168.1.100']
        normal_dest = ['8.8.8.8', '1.1.1.1', '172.217.16.14', '151.101.1.69']
        normal_protocols = ['TCP', 'UDP', 'ICMP']
        normal_ports = [80, 443, 53, 22, 123, 8080]
        
        for i in range(100):
            src = normal_ips[i % len(normal_ips)]
            dst = normal_dest[i % len(normal_dest)]
            proto = normal_protocols[i % len(normal_protocols)]
            port = normal_ports[i % len(normal_ports)]
            size = 64 + (i * 7) % 1400
            
            baseline_events.append({
                'timestamp': (base_time + timedelta(seconds=i*10)).isoformat(),
                'source_ip': src,
                'destination_ip': dst,
                'protocol': proto,
                'source_port': 1024 + (i * 3) % 60000,
                'destination_port': port,
                'packet_size': size,
                'flags': 'SYN,ACK' if proto == 'TCP' else ''
            })
        
        # ===== CURRENT DATA (With anomalies) =====
        current_events = []
        current_time = datetime.now() - timedelta(hours=1)
        
        # Normal traffic first (70 events)
        for i in range(70):
            src = normal_ips[i % len(normal_ips)]
            dst = normal_dest[i % len(normal_dest)]
            proto = normal_protocols[i % len(normal_protocols)]
            port = normal_ports[i % len(normal_ports)]
            size = 64 + (i * 7) % 1400
            
            current_events.append({
                'timestamp': (current_time + timedelta(seconds=i*5)).isoformat(),
                'source_ip': src,
                'destination_ip': dst,
                'protocol': proto,
                'source_port': 1024 + (i * 3) % 60000,
                'destination_port': port,
                'packet_size': size,
                'flags': 'SYN,ACK' if proto == 'TCP' else ''
            })
        
        # ANOMALY 1: New protocol (SCTP)
        current_events.append({
            'timestamp': (current_time + timedelta(seconds=400)).isoformat(),
            'source_ip': '192.168.1.10',
            'destination_ip': '185.130.5.10',
            'protocol': 'SCTP',
            'source_port': 1024,
            'destination_port': 9999,
            'packet_size': 1024,
            'flags': ''
        })
        
        # ANOMALY 2: Unusual port (4444 - Metasploit)
        for i in range(5):
            current_events.append({
                'timestamp': (current_time + timedelta(seconds=410 + i*2)).isoformat(),
                'source_ip': '192.168.1.20',
                'destination_ip': '185.130.5.10',
                'protocol': 'TCP',
                'source_port': 1024 + i,
                'destination_port': 4444,
                'packet_size': 512,
                'flags': 'SYN'
            })
        
        # ANOMALY 3: Traffic spike (DDoS) - 100 packets to single destination
        for i in range(100):
            current_events.append({
                'timestamp': (current_time + timedelta(seconds=500 + i*0.1)).isoformat(),
                'source_ip': f'10.0.0.{i % 255}',
                'destination_ip': '192.168.1.10',
                'protocol': 'TCP',
                'source_port': 1024 + (i % 60000),
                'destination_port': 80,
                'packet_size': 1500,
                'flags': 'SYN'
            })
        
        # ANOMALY 4: New IPs connecting
        for i in range(3):
            current_events.append({
                'timestamp': (current_time + timedelta(seconds=600 + i*5)).isoformat(),
                'source_ip': f'203.0.113.{i+1}',
                'destination_ip': '192.168.1.30',
                'protocol': 'TCP',
                'source_port': 40000 + i,
                'destination_port': 22,
                'packet_size': 256,
                'flags': 'SYN'
            })
        
        # ANOMALY 5: Data exfiltration (large outbound transfer)
        for i in range(10):
            current_events.append({
                'timestamp': (current_time + timedelta(seconds=700 + i*3)).isoformat(),
                'source_ip': '192.168.1.100',
                'destination_ip': '198.51.100.5',
                'protocol': 'TCP',
                'source_port': 50000 + i,
                'destination_port': 443,
                'packet_size': 65535,
                'flags': 'PSH,ACK'
            })
        
        # Save baseline data
        baseline_file = f"{samples_dir}/baseline.json"
        with open(baseline_file, 'w') as f:
            json.dump(baseline_events, f, indent=2)
        
        # Save current data
        current_file = f"{samples_dir}/current.json"
        with open(current_file, 'w') as f:
            json.dump(current_events, f, indent=2)
        
        # Save as CSV
        self.save_csv(baseline_events, f"{samples_dir}/baseline.csv")
        self.save_csv(current_events, f"{samples_dir}/current.csv")
        
        print(f"{Colors.OKGREEN}[+] Sample data saved to {samples_dir}/{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Files: baseline.json, current.json, baseline.csv, current.csv{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Baseline: 100 normal events | Current: 188 events with 5 anomalies{Colors.ENDC}")
        return True
    
    def save_csv(self, events, filepath):
        """Save events to CSV"""
        if not events:
            return
        
        all_fields = set()
        for event in events:
            all_fields.update(event.keys())
        all_fields = sorted(list(all_fields))
        
        with open(filepath, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=all_fields)
            writer.writeheader()
            writer.writerows(events)
    
    def load_data(self, filepath):
        """Load network traffic data from JSON or CSV"""
        try:
            if filepath.endswith('.json'):
                with open(filepath, 'r') as f:
                    return json.load(f)
            elif filepath.endswith('.csv'):
                with open(filepath, 'r') as f:
                    reader = csv.DictReader(f)
                    return list(reader)
            else:
                print(f"{Colors.FAIL}[-] Unsupported format: {filepath}{Colors.ENDC}")
                return []
        except Exception as e:
            print(f"{Colors.FAIL}[-] Failed to load {filepath}: {e}{Colors.ENDC}")
            return []
    
    def build_profile(self, events):
        """Build a traffic profile from events"""
        profile = {
            'protocols': Counter(),
            'source_ips': Counter(),
            'destination_ips': Counter(),
            'ports': Counter(),
            'connections': Counter(),
            'total_packets': len(events),
            'total_bytes': 0,
            'time_range': {'start': None, 'end': None}
        }
        
        for event in events:
            profile['protocols'][event.get('protocol', 'UNKNOWN')] += 1
            
            src = event.get('source_ip', 'UNKNOWN')
            dst = event.get('destination_ip', 'UNKNOWN')
            profile['source_ips'][src] += 1
            profile['destination_ips'][dst] += 1
            
            # Track destination port
            port = event.get('destination_port', '0')
            profile['ports'][str(port)] += 1
            
            # Track connections
            conn_key = f"{src}:{event.get('source_port', '0')}->{dst}:{port}"
            profile['connections'][conn_key] += 1
            
            # Track bytes
            size = int(event.get('packet_size', 0))
            profile['total_bytes'] += size
            
            # Track time range
            timestamp = event.get('timestamp', '')
            if timestamp:
                if profile['time_range']['start'] is None or timestamp < profile['time_range']['start']:
                    profile['time_range']['start'] = timestamp
                if profile['time_range']['end'] is None or timestamp > profile['time_range']['end']:
                    profile['time_range']['end'] = timestamp
        
        return profile
    
    def establish_baseline(self, events):
        """Establish baseline from baseline events"""
        print(f"{Colors.OKBLUE}[*] Establishing baseline...{Colors.ENDC}")
        
        self.baseline = self.build_profile(events)
        
        print(f"{Colors.OKGREEN}[+] Baseline established:{Colors.ENDC}")
        print(f"{Colors.DIM}    Total packets: {self.baseline['total_packets']}{Colors.ENDC}")
        print(f"{Colors.DIM}    Protocols: {dict(self.baseline['protocols'])}{Colors.ENDC}")
        print(f"{Colors.DIM}    Unique source IPs: {len(self.baseline['source_ips'])}{Colors.ENDC}")
        print(f"{Colors.DIM}    Unique destination IPs: {len(self.baseline['destination_ips'])}{Colors.ENDC}")
        print(f"{Colors.DIM}    Unique ports: {len(self.baseline['ports'])}{Colors.ENDC}")
        
        return self.baseline
    
    def detect_anomalies(self, current_events):
        """Detect anomalies by comparing current traffic against baseline"""
        print(f"\n{Colors.OKBLUE}[*] Detecting anomalies...{Colors.ENDC}")
        
        self.current = self.build_profile(current_events)
        
        print(f"{Colors.DIM}    Current packets: {self.current['total_packets']}{Colors.ENDC}")
        print(f"{Colors.DIM}    Current protocols: {dict(self.current['protocols'])}{Colors.ENDC}")
        print(f"{Colors.DIM}    Current unique source IPs: {len(self.current['source_ips'])}{Colors.ENDC}")
        print(f"{Colors.DIM}    Current unique ports: {len(self.current['ports'])}{Colors.ENDC}")
        
        print(f"\n{Colors.HEADER}  RUNNING ANOMALY DETECTIONS{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        # 1. New protocols
        baseline_protocols = set(self.baseline['protocols'].keys())
        current_protocols = set(self.current['protocols'].keys())
        new_protocols = current_protocols - baseline_protocols
        
        for proto in new_protocols:
            anomaly = {
                'type': 'NEW_PROTOCOL',
                'severity': 'HIGH',
                'title': f'New Protocol Detected: {proto}',
                'description': f'Protocol "{proto}" not seen in baseline ({self.current["protocols"][proto]} packets)',
                'value': proto,
                'count': self.current['protocols'][proto]
            }
            self.anomalies.append(anomaly)
            print(f"{Colors.FAIL}[!] New protocol: {proto}{Colors.ENDC}")
        
        # 2. Unusual ports (not in baseline)
        baseline_ports = set(self.baseline['ports'].keys())
        current_ports = set(self.current['ports'].keys())
        new_ports = current_ports - baseline_ports
        
        for port in new_ports:
            # Skip common ephemeral ports
            try:
                port_num = int(port)
                if 1024 <= port_num <= 65535 and port_num not in [4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337]:
                    continue
            except:
                pass
            
            anomaly = {
                'type': 'UNUSUAL_PORT',
                'severity': 'HIGH',
                'title': f'Unusual Port Detected: {port}',
                'description': f'Port {port} not seen in baseline ({self.current["ports"][port]} packets)',
                'value': port,
                'count': self.current['ports'][port]
            }
            self.anomalies.append(anomaly)
            print(f"{Colors.FAIL}[!] Unusual port: {port}{Colors.ENDC}")
        
        # 3. Traffic spikes (DDoS detection)
        # Calculate baseline average and current peak
        baseline_avg = self.baseline['total_packets']
        current_total = self.current['total_packets']
        
        # Check for spikes per destination
        dest_spikes = []
        for dst, count in self.current['destination_ips'].items():
            baseline_count = self.baseline['destination_ips'].get(dst, 0)
            if baseline_count > 0:
                ratio = count / baseline_count
                if ratio > 5:  # 5x spike
                    dest_spikes.append({
                        'destination': dst,
                        'current': count,
                        'baseline': baseline_count,
                        'ratio': ratio
                    })
            elif count > 50:  # New destination with many packets
                dest_spikes.append({
                    'destination': dst,
                    'current': count,
                    'baseline': 0,
                    'ratio': float('inf')
                })
        
        for spike in dest_spikes:
            anomaly = {
                'type': 'TRAFFIC_SPIKE',
                'severity': 'CRITICAL',
                'title': f'Traffic Spike Detected',
                'description': f'Destination {spike["destination"]}: {spike["current"]} packets (baseline: {spike["baseline"]})',
                'value': spike['destination'],
                'count': spike['current'],
                'baseline': spike['baseline'],
                'ratio': spike['ratio']
            }
            self.anomalies.append(anomaly)
            print(f"{Colors.FAIL}[!] Traffic spike to {spike['destination']}{Colors.ENDC}")
        
        # 4. New IP addresses
        baseline_src_ips = set(self.baseline['source_ips'].keys())
        current_src_ips = set(self.current['source_ips'].keys())
        new_src_ips = current_src_ips - baseline_src_ips
        
        for ip in new_src_ips:
            # Skip private IPs that might be new but normal
            if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.'):
                # Allow some new private IPs but flag if many packets
                if self.current['source_ips'][ip] < 20:
                    continue
            
            anomaly = {
                'type': 'NEW_IP',
                'severity': 'MEDIUM',
                'title': f'New Source IP Detected: {ip}',
                'description': f'IP {ip} not seen in baseline ({self.current["source_ips"][ip]} packets)',
                'value': ip,
                'count': self.current['source_ips'][ip]
            }
            self.anomalies.append(anomaly)
            print(f"{Colors.FAIL}[!] New source IP: {ip}{Colors.ENDC}")
        
        # 5. Data exfiltration (large outbound transfers)
        # Group current events by source IP and destination
        outbound = defaultdict(int)
        outbound_events = defaultdict(list)
        
        for event in current_events:
            src = event.get('source_ip', '')
            dst = event.get('destination_ip', '')
            size = int(event.get('packet_size', 0))
            
            # Check if outbound (private to public)
            if (src.startswith('192.168.') or src.startswith('10.') or src.startswith('172.')) and \
               not (dst.startswith('192.168.') or dst.startswith('10.') or dst.startswith('172.')):
                outbound[f"{src}->{dst}"] += size
                outbound_events[f"{src}->{dst}"].append(event)
        
        for key, total_bytes in outbound.items():
            if total_bytes > 100000:  # > 100 KB
                anomaly = {
                    'type': 'DATA_EXFILTRATION',
                    'severity': 'CRITICAL',
                    'title': f'Potential Data Exfiltration',
                    'description': f'Large outbound transfer: {key} ({total_bytes // 1024} KB)',
                    'value': key,
                    'bytes': total_bytes
                }
                self.anomalies.append(anomaly)
                print(f"{Colors.FAIL}[!] Data exfiltration: {key}{Colors.ENDC}")
        
        print(f"\n{Colors.FAIL}[!] Total anomalies detected: {len(self.anomalies)}{Colors.ENDC}")
        return self.anomalies
    
    def build_timeline(self, current_events):
        """Build timeline of anomalous events"""
        print(f"\n{Colors.OKBLUE}[*] Building timeline...{Colors.ENDC}")
        
        # Sort current events by time
        sorted_events = sorted(current_events, key=lambda x: x.get('timestamp', ''))
        
        # Find events that match anomalies
        for event in sorted_events:
            proto = event.get('protocol', '')
            port = str(event.get('destination_port', ''))
            src = event.get('source_ip', '')
            dst = event.get('destination_ip', '')
            
            is_anomaly = False
            anomaly_type = ''
            
            # Check new protocols
            if proto in [a['value'] for a in self.anomalies if a['type'] == 'NEW_PROTOCOL']:
                is_anomaly = True
                anomaly_type = 'NEW_PROTOCOL'
            
            # Check unusual ports
            if port in [a['value'] for a in self.anomalies if a['type'] == 'UNUSUAL_PORT']:
                is_anomaly = True
                anomaly_type = 'UNUSUAL_PORT'
            
            # Check new IPs
            if src in [a['value'] for a in self.anomalies if a['type'] == 'NEW_IP']:
                is_anomaly = True
                anomaly_type = 'NEW_IP'
            
            if is_anomaly:
                self.timeline.append({
                    'timestamp': event.get('timestamp', ''),
                    'type': anomaly_type,
                    'source_ip': src,
                    'destination_ip': dst,
                    'protocol': proto,
                    'port': port,
                    'description': f"{src} → {dst} ({proto}:{port})"
                })
        
        print(f"{Colors.OKGREEN}[+] Timeline built with {len(self.timeline)} anomalous events{Colors.ENDC}")
    
    def generate_report(self):
        """Generate HTML report"""
        print(f"\n{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")
        
        # Count anomalies by severity
        critical = [a for a in self.anomalies if a.get('severity') == 'CRITICAL']
        high = [a for a in self.anomalies if a.get('severity') == 'HIGH']
        medium = [a for a in self.anomalies if a.get('severity') == 'MEDIUM']
        low = [a for a in self.anomalies if a.get('severity') == 'LOW']
        
        # Calculate percentage changes
        baseline_packets = self.baseline['total_packets']
        current_packets = self.current['total_packets']
        packet_change = ((current_packets - baseline_packets) / baseline_packets * 100) if baseline_packets > 0 else 0
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Network Baseline Analysis Report</title>
    <style>
        body {{font-family:'Segoe UI',sans-serif;background:#1a1a2e;color:#e0e0e0;padding:20px;}}
        .container {{max-width:1200px;margin:0 auto;}}
        .header {{background:linear-gradient(135deg,#16213e,#0f3460);padding:30px;border-radius:10px;margin-bottom:20px;}}
        .header h1 {{color:#00d4ff;}}
        .header .warning {{color:#ff4444;font-weight:bold;}}
        .section {{background:#2d2d44;padding:20px;border-radius:10px;margin:15px 0;}}
        .section h2 {{color:#00d4ff;border-bottom:1px solid #3d3d5a;padding-bottom:10px;}}
        .stats {{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:15px;margin:20px 0;}}
        .stat-card {{background:#2d2d44;padding:20px;border-radius:10px;text-align:center;}}
        .stat-card .number {{font-size:32px;font-weight:bold;color:#00d4ff;}}
        .stat-card .label {{color:#888;font-size:12px;margin-top:5px;}}
        .stat-card.critical .number {{color:#ff0040;}}
        .stat-card.high .number {{color:#ff4444;}}
        .stat-card.medium .number {{color:#ffa500;}}
        .stat-card.low .number {{color:#4a90d9;}}
        .anomaly {{background:#2d2d44;padding:15px;margin:10px 0;border-radius:8px;border-left:4px solid #ffa500;}}
        .anomaly.critical {{border-color:#ff0040;}}
        .anomaly.high {{border-color:#ff4444;}}
        .anomaly.medium {{border-color:#ffa500;}}
        .anomaly.low {{border-color:#4a90d9;}}
        .anomaly .type {{color:#00d4ff;font-weight:bold;}}
        .anomaly .sev {{font-weight:bold;}}
        .sev-critical {{color:#ff0040;}}
        .sev-high {{color:#ff4444;}}
        .sev-medium {{color:#ffa500;}}
        .sev-low {{color:#4a90d9;}}
        .anomaly .details {{color:#ccc;}}
        .timeline {{background:#1a1a3e;padding:10px;border-radius:4px;margin:5px 0;}}
        .timeline .event {{padding:5px;border-left:3px solid #ffa500;margin:3px 0;}}
        .table {{width:100%;border-collapse:collapse;}}
        .table th {{color:#00d4ff;text-align:left;padding:10px;border-bottom:1px solid #3d3d5a;}}
        .table td {{padding:10px;border-bottom:1px solid #2d2d44;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
        .tag {{display:inline-block;background:#1a1a3e;padding:2px 8px;border-radius:4px;margin:2px;font-size:12px;}}
        .change-positive {{color:#ff4444;}}
        .change-negative {{color:#00ff88;}}
        .bar-chart {{display:flex;align-items:center;margin:5px 0;}}
        .bar {{height:20px;background:#00d4ff;border-radius:4px;margin-right:10px;}}
        .bar-label {{color:#888;font-size:12px;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>📊 Network Baseline Analysis Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Baseline: {baseline_packets} packets | Current: {current_packets} packets 
            (<span class="{'change-positive' if packet_change > 0 else 'change-negative'}">{packet_change:+.1f}%</span>)</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <div class="number">{len(self.anomalies)}</div>
            <div class="label">Total Anomalies</div>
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
        <h2>📊 Baseline vs Current Comparison</h2>
        <table class="table">
            <tr>
                <th>Metric</th>
                <th>Baseline</th>
                <th>Current</th>
                <th>Change</th>
            </tr>
            <tr>
                <td>Total Packets</td>
                <td>{baseline_packets}</td>
                <td>{current_packets}</td>
                <td class="{'change-positive' if packet_change > 0 else 'change-negative'}">{packet_change:+.1f}%</td>
            </tr>
            <tr>
                <td>Protocols</td>
                <td>{len(self.baseline['protocols'])}</td>
                <td>{len(self.current['protocols'])}</td>
                <td class="{'change-positive' if len(self.current['protocols']) > len(self.baseline['protocols']) else 'change-negative'}">
                    {len(self.current['protocols']) - len(self.baseline['protocols']):+d}
                </td>
            </tr>
            <tr>
                <td>Unique Source IPs</td>
                <td>{len(self.baseline['source_ips'])}</td>
                <td>{len(self.current['source_ips'])}</td>
                <td class="{'change-positive' if len(self.current['source_ips']) > len(self.baseline['source_ips']) else 'change-negative'}">
                    {len(self.current['source_ips']) - len(self.baseline['source_ips']):+d}
                </td>
            </tr>
            <tr>
                <td>Unique Destination IPs</td>
                <td>{len(self.baseline['destination_ips'])}</td>
                <td>{len(self.current['destination_ips'])}</td>
                <td class="{'change-positive' if len(self.current['destination_ips']) > len(self.baseline['destination_ips']) else 'change-negative'}">
                    {len(self.current['destination_ips']) - len(self.baseline['destination_ips']):+d}
                </td>
            </tr>
            <tr>
                <td>Unique Ports</td>
                <td>{len(self.baseline['ports'])}</td>
                <td>{len(self.current['ports'])}</td>
                <td class="{'change-positive' if len(self.current['ports']) > len(self.baseline['ports']) else 'change-negative'}">
                    {len(self.current['ports']) - len(self.baseline['ports']):+d}
                </td>
            </tr>
        </table>
    </div>
    
    <div class="section">
        <h2>📈 Protocol Distribution</h2>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;">
            <div>
                <h3 style="color:#888;font-size:14px;">Baseline</h3>"""
        
        # Baseline protocol bars
        baseline_total = sum(self.baseline['protocols'].values())
        for proto, count in self.baseline['protocols'].most_common(10):
            pct = (count / baseline_total * 100) if baseline_total > 0 else 0
            html += f"""
                <div class="bar-chart">
                    <div class="bar" style="width:{min(pct*3, 300)}px;"></div>
                    <span class="bar-label">{proto}: {count} ({pct:.1f}%)</span>
                </div>"""
        
        html += """
            </div>
            <div>
                <h3 style="color:#888;font-size:14px;">Current</h3>"""
        
        # Current protocol bars
        current_total = sum(self.current['protocols'].values())
        for proto, count in self.current['protocols'].most_common(10):
            pct = (count / current_total * 100) if current_total > 0 else 0
            html += f"""
                <div class="bar-chart">
                    <div class="bar" style="width:{min(pct*3, 300)}px;background:{'#ff4444' if proto not in self.baseline['protocols'] else '#00d4ff'};"></div>
                    <span class="bar-label">{proto}: {count} ({pct:.1f}%)</span>
                </div>"""
        
        html += """
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>⚠️ Anomalies Detected</h2>"""
        
        if not self.anomalies:
            html += '<p style="color:#00ff88;">✅ No anomalies detected</p>'
        else:
            for anomaly in self.anomalies:
                sev_class = anomaly.get('severity', 'low').lower()
                html += f"""
        <div class="anomaly {sev_class}">
            <div>
                <span class="type">{anomaly.get('type', 'UNKNOWN')}</span>
                <span class="sev sev-{sev_class}">[{anomaly.get('severity', 'LOW')}]</span>
            </div>
            <div class="details">{anomaly.get('title', '')}</div>
            <div class="details" style="font-size:12px;color:#888;">{anomaly.get('description', '')}</div>"""
                
                if 'count' in anomaly:
                    html += f'<div style="font-size:12px;color:#888;">Count: {anomaly["count"]}</div>'
                
                html += '</div>'
        
        html += """
    </div>
    
    <div class="section">
        <h2>📅 Anomaly Timeline</h2>"""
        
        if self.timeline:
            for event in self.timeline[:20]:
                html += f"""
        <div class="timeline">
            <div class="event">
                <strong>[{event.get('type', 'UNKNOWN')}]</strong> 
                {event.get('description', '')}
                <span style="color:#888;font-size:11px;"> | {event.get('timestamp', '')[:19]}</span>
            </div>
        </div>"""
            if len(self.timeline) > 20:
                html += f'<p style="color:#888;">... and {len(self.timeline)-20} more events</p>'
        else:
            html += '<p style="color:#00ff88;">No anomalous events in timeline</p>'
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Network Anomalies</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Network Segmentation</td><td>Isolate critical systems on separate VLANs</td></tr>
            <tr><td>IDS/IPS</td><td>Deploy intrusion detection/prevention systems</td></tr>
            <tr><td>Traffic Encryption</td><td>Use TLS/VPN to protect data in transit</td></tr>
            <tr><td>Regular Baselining</td><td>Continuously update traffic baselines</td></tr>
            <tr><td>Anomaly Detection Tuning</td><td>Reduce false positives through tuning</td></tr>
            <tr><td>Threat Intelligence</td><td>Integrate feeds to identify known bad IPs</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Network Baselining Tool | 100 Ethical Hacking Projects</p>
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
        print(f"{Colors.BOLD}  BASELINE ANALYSIS SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Baseline packets: {self.baseline['total_packets']}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Current packets: {self.current['total_packets']}{Colors.ENDC}")
        print(f"{Colors.FAIL}Anomalies detected: {len(self.anomalies)}{Colors.ENDC}")
        
        if self.anomalies:
            print(f"\n{Colors.BOLD}Anomaly Types:{Colors.ENDC}")
            types = Counter([a['type'] for a in self.anomalies])
            for t, count in types.most_common():
                print(f"  {Colors.CYAN}{t}{Colors.ENDC}: {count}")
        
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def run(self, baseline_file, current_file):
        """Main execution"""
        self.banner()
        
        # Load baseline data
        print(f"{Colors.OKBLUE}[*] Loading baseline data from {baseline_file}...{Colors.ENDC}")
        baseline_events = self.load_data(baseline_file)
        if not baseline_events:
            print(f"{Colors.FAIL}[-] No baseline events loaded{Colors.ENDC}")
            return
        
        # Load current data
        print(f"{Colors.OKBLUE}[*] Loading current data from {current_file}...{Colors.ENDC}")
        current_events = self.load_data(current_file)
        if not current_events:
            print(f"{Colors.FAIL}[-] No current events loaded{Colors.ENDC}")
            return
        
        # Establish baseline
        self.establish_baseline(baseline_events)
        
        # Detect anomalies
        self.detect_anomalies(current_events)
        
        # Build timeline
        self.build_timeline(current_events)
        
        # Generate report
        self.generate_report()
        
        # Print summary
        self.print_summary()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Network Baselining Tool")
    parser.add_argument("--baseline", help="Baseline traffic file (JSON/CSV)")
    parser.add_argument("--current", help="Current traffic file (JSON/CSV)")
    parser.add_argument("--output", default="baseline_report.html", help="HTML report file")
    parser.add_argument("--generate-samples", action="store_true", help="Generate sample data")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    baseliner = NetworkBaseliner(output_file=args.output, verbose=args.verbose)
    
    if args.generate_samples:
        baseliner.generate_sample_data()
        return
    
    if not args.baseline or not args.current:
        print(f"{Colors.WARNING}[!] Please specify --baseline and --current{Colors.ENDC}")
        print(f"{Colors.DIM}[*] Or use --generate-samples to create sample data{Colors.ENDC}")
        sys.exit(1)
    
    baseliner.run(args.baseline, args.current)

if __name__ == "__main__":
    main()
