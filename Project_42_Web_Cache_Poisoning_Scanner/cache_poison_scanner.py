#!/usr/bin/env python3
"""
==============================================================
  PROJECT #42 — Web Cache Poisoning Scanner
  Detects web cache poisoning vulnerabilities
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only test on sites you own or have permission to test
- Do not use for malicious purposes
- This is a cybersecurity learning tool

FEATURES:
- Detect cache poisoning with malicious headers
- Test cache key manipulation (canary headers)
- Detect unkeyed inputs affecting cache responses
- Generate HTML report

DEFENSES AGAINST WEB CACHE POISONING:
1. Cache key normalization
2. Header validation and sanitization
3. Cache partitioning by header values
4. Disable caching for sensitive endpoints
5. Use of cache-control headers
6. Content Security Policy (CSP)
==============================================================

USAGE:
--------
  # Basic scan
  python cache_poison_scanner.py --url https://example.com
  
  # With custom headers
  python cache_poison_scanner.py --url https://example.com --headers "X-Custom: test"
  
  # With delay to avoid rate limiting
  python cache_poison_scanner.py --url https://example.com --delay 2
  
  # Verbose output
  python cache_poison_scanner.py --url https://example.com --verbose
==============================================================

"""

import os
import sys
import time
import re
import json
import hashlib
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlencode

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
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

# Cache poisoning vectors
CACHE_POISON_VECTORS = {
    'X-Forwarded-Host': {
        'headers': {
            'X-Forwarded-Host': 'attacker.com',
            'X-Forwarded-Scheme': 'https',
            'X-Forwarded-Proto': 'https'
        },
        'description': 'X-Forwarded-Host header injection',
        'severity': 'HIGH'
    },
    'X-Original-URL': {
        'headers': {
            'X-Original-URL': '/admin',
            'X-Rewrite-URL': '/admin',
            'X-Forwarded-URL': '/admin'
        },
        'description': 'X-Original-URL path rewriting',
        'severity': 'HIGH'
    },
    'X-Forwarded-For': {
        'headers': {
            'X-Forwarded-For': '127.0.0.1',
            'X-Real-IP': '127.0.0.1',
            'X-Client-IP': '127.0.0.1'
        },
        'description': 'X-Forwarded-For IP spoofing',
        'severity': 'MEDIUM'
    },
    'Cache-Control': {
        'headers': {
            'Cache-Control': 'public, max-age=99999999',
            'Pragma': 'cache',
            'Expires': 'Fri, 31 Dec 9999 23:59:59 GMT'
        },
        'description': 'Cache-Control header manipulation',
        'severity': 'MEDIUM'
    },
    'Accept-Encoding': {
        'headers': {
            'Accept-Encoding': 'gzip, deflate, br',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Charset': 'UTF-8'
        },
        'description': 'Accept-Encoding based cache poisoning',
        'severity': 'LOW'
    },
    'X-HTTP-Method-Override': {
        'headers': {
            'X-HTTP-Method-Override': 'GET',
            'X-Method-Override': 'GET',
            'X-Override-Method': 'GET'
        },
        'description': 'HTTP method override cache bypass',
        'severity': 'MEDIUM'
    },
    'Content-Length': {
        'headers': {
            'Content-Length': '0',
            'Transfer-Encoding': 'chunked'
        },
        'description': 'Content-Length manipulation',
        'severity': 'MEDIUM'
    },
    'X-Forwarded-Prefix': {
        'headers': {
            'X-Forwarded-Prefix': '/malicious',
            'X-Forwarded-Path': '/malicious'
        },
        'description': 'X-Forwarded-Prefix path manipulation',
        'severity': 'HIGH'
    },
    'X-Cache-Key': {
        'headers': {
            'X-Cache-Key': 'malicious',
            'X-Cache-Key-Prefix': 'malicious'
        },
        'description': 'Cache key manipulation',
        'severity': 'HIGH'
    },
    'User-Agent': {
        'headers': {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        'description': 'User-Agent based cache poisoning',
        'severity': 'LOW'
    }
}

class CachePoisonScanner:
    def __init__(self, target_url, custom_headers=None, delay=0.5, timeout=10, verbose=False, output_file="cache_report.html"):
        self.target_url = target_url
        self.custom_headers = custom_headers or {}
        self.delay = delay
        self.timeout = timeout
        self.verbose = verbose
        self.output_file = output_file
        self.session = None
        self.original_response = None
        self.original_headers = {}
        self.findings = []
        self.total_tests = 0
        self.vulnerable_tests = 0
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #42 — Web Cache Poisoning Scanner{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Detecting web cache poisoning vulnerabilities{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only test on sites you own or have permission to test.{Colors.ENDC}\n")
        
        print(f"{Colors.OKGREEN}[+] Target: {self.target_url}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Custom headers: {self.custom_headers}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Delay: {self.delay}s{Colors.ENDC}\n")
    
    def setup_session(self):
        """Setup requests session with retries"""
        if not REQUESTS_AVAILABLE:
            return False
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'CachePoisonScanner/1.0 (Educational)'
        })
        
        # Add custom headers
        self.session.headers.update(self.custom_headers)
        
        return True
    
    def get_baseline_response(self):
        """Get baseline response without any cache poisoning headers"""
        print(f"{Colors.OKBLUE}[*] Getting baseline response...{Colors.ENDC}")
        
        try:
            response = self.session.get(self.target_url, timeout=self.timeout)
            self.original_response = response
            self.original_headers = dict(response.headers)
            
            print(f"{Colors.OKGREEN}[+] Baseline status: {response.status_code}{Colors.ENDC}")
            print(f"{Colors.OKGREEN}[+] Cache headers: {self.get_cache_headers()}{Colors.ENDC}")
            
            return response
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Error getting baseline: {e}{Colors.ENDC}")
            return None
    
    def get_cache_headers(self):
        """Extract cache-related headers from response"""
        cache_headers = []
        for header in ['Cache-Control', 'Pragma', 'Expires', 'Age', 'X-Cache', 'CF-Cache-Status']:
            if header in self.original_headers:
                cache_headers.append(f"{header}: {self.original_headers[header]}")
        return ', '.join(cache_headers) if cache_headers else 'None'
    
    def get_canary_value(self):
        """Generate a unique canary value for cache key testing"""
        import uuid
        return f"canary-{uuid.uuid4().hex[:8]}"
    
    def test_cache_poison_vector(self, vector_name, vector_data):
        """Test a single cache poisoning vector"""
        print(f"\n{Colors.OKBLUE}[*] Testing: {vector_name}{Colors.ENDC}")
        
        headers = vector_data['headers'].copy()
        
        # Add custom headers if provided
        for key, value in self.custom_headers.items():
            headers[key] = value
        
        # Create a copy of the session with test headers
        test_session = requests.Session()
        test_session.headers.update(headers)
        
        try:
            # Send request with poisoned headers
            response = test_session.get(self.target_url, timeout=self.timeout)
            self.total_tests += 1
            
            # Check if response is significantly different from baseline
            is_different = self.is_response_different(response)
            
            if is_different:
                # Check if the difference is cacheable
                is_cacheable = self.is_cacheable(response)
                poisoned_response = self.is_poisoned_response(response)
                
                finding = {
                    'vector': vector_name,
                    'description': vector_data['description'],
                    'severity': vector_data['severity'],
                    'headers': headers,
                    'status_code': response.status_code,
                    'content_length': len(response.text),
                    'is_cacheable': is_cacheable,
                    'is_poisoned': poisoned_response,
                    'response_preview': response.text[:500] + '...' if len(response.text) > 500 else response.text,
                    'cache_headers': self.get_cache_headers_for_response(response)
                }
                
                self.findings.append(finding)
                self.vulnerable_tests += 1
                
                print(f"{Colors.FAIL}[!] POTENTIAL VULNERABILITY: {vector_name}{Colors.ENDC}")
                print(f"{Colors.WARNING}[!] Status: {response.status_code}{Colors.ENDC}")
                print(f"{Colors.WARNING}[!] Cacheable: {is_cacheable}{Colors.ENDC}")
                print(f"{Colors.WARNING}[!] Poisoned: {poisoned_response}{Colors.ENDC}")
            else:
                print(f"{Colors.OKGREEN}[✓] No significant difference found{Colors.ENDC}")
            
            # Add delay between requests
            time.sleep(self.delay)
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Error testing {vector_name}: {e}{Colors.ENDC}")
    
    def is_response_different(self, response):
        """Check if response is significantly different from baseline"""
        if not self.original_response:
            return False
        
        # Check status code difference
        if response.status_code != self.original_response.status_code:
            return True
        
        # Check content length difference
        len_diff = abs(len(response.text) - len(self.original_response.text))
        if len_diff > 500:
            return True
        
        # Check content difference (simplified)
        if len(response.text) > 100 and len(self.original_response.text) > 100:
            # Check for key differences in content
            if response.text[:200] != self.original_response.text[:200]:
                return True
        
        # Check header differences
        for header in ['Location', 'Content-Type', 'Server']:
            if response.headers.get(header) != self.original_response.headers.get(header):
                return True
        
        return False
    
    def get_cache_headers_for_response(self, response):
        """Extract cache headers from a response"""
        cache_headers = []
        for header in ['Cache-Control', 'Pragma', 'Expires', 'Age', 'X-Cache', 'CF-Cache-Status']:
            if header in response.headers:
                cache_headers.append(f"{header}: {response.headers[header]}")
        return ', '.join(cache_headers) if cache_headers else 'None'
    
    def is_cacheable(self, response):
        """Check if response is cacheable"""
        cache_control = response.headers.get('Cache-Control', '')
        
        if 'no-cache' in cache_control or 'no-store' in cache_control:
            return False
        
        if 'public' in cache_control or 'max-age' in cache_control:
            return True
        
        if response.status_code in [200, 301, 302, 304]:
            return True
        
        return False
    
    def is_poisoned_response(self, response):
        """Check if response appears to be poisoned"""
        # Check for injected content
        poisoned_indicators = [
            'attacker.com',
            'malicious',
            'admin',
            '<!--',
            '<?php',
            '<script>'
        ]
        
        for indicator in poisoned_indicators:
            if indicator in response.text.lower():
                return True
        
        # Check for unexpected headers
        unexpected_headers = ['X-Forwarded-Host', 'X-Original-URL', 'X-Rewrite-URL']
        for header in unexpected_headers:
            if header in response.headers:
                return True
        
        return False
    
    def run_scan(self):
        """Run the cache poisoning scan"""
        self.banner()
        
        if not self.setup_session():
            print(f"{Colors.FAIL}[-] Failed to setup session{Colors.ENDC}")
            return
        
        # Get baseline response
        baseline = self.get_baseline_response()
        if not baseline:
            print(f"{Colors.FAIL}[-] Failed to get baseline response{Colors.ENDC}")
            return
        
        # Test each cache poisoning vector
        for vector_name, vector_data in CACHE_POISON_VECTORS.items():
            self.test_cache_poison_vector(vector_name, vector_data)
        
        # Print summary
        self.print_summary()
        
        # Generate report
        self.generate_report()
    
    def print_summary(self):
        """Print scan summary"""
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  SCAN SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}[+] Total tests: {self.total_tests}{Colors.ENDC}")
        print(f"{Colors.FAIL}[+] Vulnerable tests: {self.vulnerable_tests}{Colors.ENDC}")
        
        if self.findings:
            print(f"\n{Colors.FAIL}Vulnerabilities found:{Colors.ENDC}")
            for finding in self.findings:
                severity_color = Colors.FAIL if finding['severity'] == 'HIGH' else Colors.WARNING
                print(f"  {severity_color}• [{finding['severity']}] {finding['vector']}{Colors.ENDC}")
                print(f"    {finding['description']}")
        
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def generate_report(self):
        """Generate HTML report"""
        print(f"{Colors.OKBLUE}[*] Generating HTML report...{Colors.ENDC}")
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Web Cache Poisoning Scan Report</title>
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
        .finding.high {{border-color:#ff0040;}}
        .finding.medium {{border-color:#ffa500;}}
        .finding.low {{border-color:#4a90d9;}}
        .finding .vector {{color:#00d4ff;font-weight:bold;}}
        .finding .sev {{font-weight:bold;}}
        .sev-high {{color:#ff0040;}}
        .sev-medium {{color:#ffa500;}}
        .sev-low {{color:#4a90d9;}}
        .finding .desc {{color:#ccc;}}
        .defense {{background:#0f3460;padding:15px;border-radius:8px;margin-top:20px;}}
        .defense h3 {{color:#00d4ff;}}
        .defense td {{color:#ccc;padding:5px;}}
        .baseline {{background:#1a1a3e;padding:10px;border-radius:4px;font-family:monospace;font-size:12px;}}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔍 Web Cache Poisoning Scan Report</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Target: {self.target_url}</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <div class="section">
        <h2>📊 Scan Statistics</h2>
        <div>
            <div class="stat-box"><div class="value">{self.total_tests}</div><div class="label">Tests Performed</div></div>
            <div class="stat-box"><div class="value">{self.vulnerable_tests}</div><div class="label">Vulnerabilities Found</div></div>
        </div>
    </div>
    
    <div class="section">
        <h2>📋 Baseline Response</h2>
        <div class="baseline">
            <p><strong>Status:</strong> {self.original_response.status_code if self.original_response else 'N/A'}</p>
            <p><strong>Cache Headers:</strong> {self.get_cache_headers() if self.original_response else 'N/A'}</p>
            <p><strong>Content Length:</strong> {len(self.original_response.text) if self.original_response else 'N/A'}</p>
        </div>
    </div>
    
    <div class="section">
        <h2>⚠️ Vulnerabilities Found</h2>"""
        
        if not self.findings:
            html += '<p style="color:#00ff88;">✅ No vulnerabilities found!</p>'
        else:
            for finding in self.findings:
                sev_class = finding['severity'].lower()
                html += f"""
        <div class="finding {sev_class}">
            <div>
                <span class="vector">🔴 {finding['vector']}</span>
                <span class="sev sev-{sev_class}">[{finding['severity']}]</span>
            </div>
            <div class="desc">{finding['description']}</div>
            <div style="font-size:12px;color:#888;margin-top:5px;">
                <strong>Status:</strong> {finding['status_code']} |
                <strong>Cacheable:</strong> {finding['is_cacheable']} |
                <strong>Poisoned:</strong> {finding['is_poisoned']}
            </div>
            <div style="font-size:12px;color:#888;">
                <strong>Cache Headers:</strong> {finding['cache_headers']}
            </div>
            <details>
                <summary style="cursor:pointer;color:#00d4ff;font-size:12px;">Response Preview</summary>
                <pre style="background:#0a0a1a;padding:10px;border-radius:4px;font-size:11px;max-height:200px;overflow-y:auto;">{finding['response_preview']}</pre>
            </details>
        </div>"""
        
        html += """
    </div>
    
    <div class="section defense">
        <h3>🛡️ Defenses Against Web Cache Poisoning</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Cache Key Normalization</td><td>Normalize cache keys to prevent poisoning</td></tr>
            <tr><td>Header Validation</td><td>Validate and sanitize all headers</td></tr>
            <tr><td>Cache Partitioning</td><td>Partition cache by header values</td></tr>
            <tr><td>Disable Caching</td><td>Disable caching for sensitive endpoints</td></tr>
            <tr><td>Cache-Control Headers</td><td>Use proper cache-control headers</td></tr>
            <tr><td>Content Security Policy</td><td>Implement CSP to prevent impact</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Web Cache Poisoning Scanner | 100 Ethical Hacking Projects</p>
        <p>⚠️ For Educational Purposes Only ⚠️</p>
    </div>
</div>
</body>
</html>"""
        
        with open(self.output_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"{Colors.OKGREEN}[+] Report saved to {self.output_file}{Colors.ENDC}")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Web Cache Poisoning Scanner")
    parser.add_argument("--url", required=True, help="Target URL")
    parser.add_argument("--headers", help="Custom headers (JSON format)")
    parser.add_argument("--delay", type=float, default=0.5, help="Delay between requests")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--output", default="cache_report.html", help="HTML report file")
    
    args = parser.parse_args()
    
    custom_headers = {}
    if args.headers:
        try:
            custom_headers = json.loads(args.headers)
        except:
            print(f"{Colors.FAIL}[-] Invalid headers JSON{Colors.ENDC}")
            sys.exit(1)
    
    scanner = CachePoisonScanner(
        target_url=args.url,
        custom_headers=custom_headers,
        delay=args.delay,
        timeout=args.timeout,
        verbose=args.verbose,
        output_file=args.output
    )
    
    scanner.run_scan()

if __name__ == "__main__":
    main()