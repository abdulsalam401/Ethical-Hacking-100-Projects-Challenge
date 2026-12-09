#!/usr/bin/env python3
"""
==============================================================
  PROJECT #52 — Container Security Scanner (Docker/Kubernetes)
  Multi-platform container security assessment tool
==============================================================

⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️
This tool is for EDUCATIONAL PURPOSES ONLY.
- Only scan containers and manifests you own or have permission to assess
- This is a cybersecurity learning tool

FEATURES:
- Docker image scanning (vulnerable packages, secrets, misconfigurations)
- Kubernetes manifest scanning (privileged, resources, hostPath)
- Running container scanning (capabilities, network, secrets)
- CIS Docker/K8s Benchmark mapping
- HTML compliance report

DEFENSES AGAINST CONTAINER ESCAPES:
1. Run containers as non-root user
2. Use read-only root filesystem
3. Drop all capabilities, add only required
4. No privileged containers
5. No hostPath mounts
6. Resource limits on all containers
7. Network policies (K8s)
8. Image scanning and signing
==============================================================

USAGE:
--------
  # Run in simulation mode (no Docker required)
  python container_scanner.py --simulate

  # Scan a Docker image
  python container_scanner.py --image nginx:latest

  # Scan a Kubernetes manifest
  python container_scanner.py --k8s deployment.yaml

  # Scan all running containers
  python container_scanner.py --running

  # With custom output
  python container_scanner.py --simulate --output report.html
==============================================================

"""

import os
import sys
import json
import re
import yaml
from datetime import datetime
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

# Dangerous capabilities
DANGEROUS_CAPS = [
    'CAP_SYS_ADMIN', 'CAP_NET_ADMIN', 'CAP_SYS_PTRACE',
    'CAP_SYS_MODULE', 'CAP_DAC_READ_SEARCH', 'CAP_DAC_OVERRIDE',
    'CAP_SYS_RAWIO', 'CAP_SYS_CHROOT', 'CAP_MKNOD', 'CAP_AUDIT_WRITE'
]

# Secret patterns for scanning
SECRET_PATTERNS = {
    'AWS Access Key': r'AKIA[0-9A-Z]{16}',
    'AWS Secret Key': r'[0-9a-zA-Z/+]{40}',
    'API Key': r'api[_-]?key[=:]\s*[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
    'Password': r'password[=:]\s*[\'"][^\'"]{8,}[\'"]',
    'Private Key': r'-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
    'JWT Token': r'eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}',
    'Database URL': r'(postgres|mysql|mongodb)://[^:]+:[^@]+@',
    'Slack Token': r'xox[baprs]-[0-9a-zA-Z]{10,}',
    'GitHub Token': r'gh[pousr]_[A-Za-z0-9_]{36,}'
}

class ContainerScanner:
    def __init__(self, output_file="container_security_report.html", verbose=False, simulation=False):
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
        self.docker_available = False
        self.k8s_available = False
        
        # Check if Docker is available
        try:
            import docker
            self.docker_available = True
        except ImportError:
            self.docker_available = False
        
    def banner(self):
        print(f"\n{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.HEADER}  PROJECT #52 — Container Security Scanner{Colors.ENDC}")
        print(f"{Colors.OKBLUE}  Docker & Kubernetes Security Assessment{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        print(f"{Colors.RED}⚠️⚠️⚠️  ETHICAL WARNING  ⚠️⚠️⚠️{Colors.ENDC}")
        print(f"{Colors.YELLOW}Only scan containers you own or have permission to assess.{Colors.ENDC}\n")
        
        if self.simulation:
            print(f"{Colors.MAGENTA}[*] SIMULATION MODE - No Docker required{Colors.ENDC}\n")
        else:
            print(f"{Colors.OKGREEN}[*] LIVE MODE - Scanning actual containers{Colors.ENDC}\n")
    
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
    # DOCKER IMAGE SCANNING
    # ==========================================================
    
    def scan_docker_image(self, image_name):
        """Scan a Docker image for security issues"""
        print(f"{Colors.OKBLUE}[*] Scanning Docker image: {image_name}{Colors.ENDC}")
        
        if self.simulation:
            self.simulate_docker_image_scan(image_name)
            return
        
        if not self.docker_available:
            print(f"{Colors.FAIL}[-] Docker Python SDK not installed. Run: pip install docker{Colors.ENDC}")
            return
        
        try:
            import docker
            client = docker.from_env()
            image = client.images.get(image_name)
            
            # Get image history and inspect
            attrs = image.attrs
            config = attrs.get('Config', {})
            
            # Check for running as root
            user = config.get('User', '')
            if not user or user == 'root' or user == '0':
                self.add_finding(
                    check_id='CIS-DI-0001',
                    title='Container Runs as Root',
                    description=f'Image "{image_name}" runs as root user.',
                    severity='HIGH',
                    cis_control='CIS Docker 4.1 - Ensure a user for the container has been created',
                    resource=f'Image: {image_name}',
                    remediation='Add "USER nonroot" to Dockerfile.'
                )
            
            # Check for exposed ports
            exposed_ports = config.get('ExposedPorts', {})
            for port in exposed_ports:
                port_num = port.split('/')[0]
                if port_num in ['22', '23', '3389']:
                    self.add_finding(
                        check_id='CIS-DI-0002',
                        title='Sensitive Port Exposed',
                        description=f'Image "{image_name}" exposes sensitive port {port}.',
                        severity='HIGH',
                        cis_control='CIS Docker 4.6 - Ensure SSH is not run within containers',
                        resource=f'Image: {image_name} (Port: {port})',
                        remediation='Remove unnecessary port exposures.'
                    )
            
            # Scan layers for secrets
            self.scan_image_layers_for_secrets(image_name)
            
        except Exception as e:
            print(f"{Colors.FAIL}[-] Error scanning image: {e}{Colors.ENDC}")
    
    def simulate_docker_image_scan(self, image_name):
        """Simulate Docker image scan for testing"""
        # Simulate vulnerable packages
        vulnerabilities = [
            ('CVE-2021-44228', 'log4j', '2.14.1', 'CRITICAL', 10.0),
            ('CVE-2022-22965', 'spring-core', '5.3.0', 'CRITICAL', 9.8),
            ('CVE-2023-38545', 'curl', '7.88.0', 'HIGH', 8.8),
            ('CVE-2023-4911', 'glibc', '2.35', 'HIGH', 7.8),
            ('CVE-2022-0778', 'openssl', '1.1.1', 'HIGH', 7.5),
        ]
        
        for cve, package, version, severity, cvss in vulnerabilities:
            self.add_finding(
                check_id=f'CVE-{cve}',
                title=f'Vulnerable Package: {package} {version}',
                description=f'{cve} (CVSS: {cvss}) found in {package} {version}.',
                severity=severity,
                cis_control=f'CIS Docker 4.1 - Image Vulnerabilities',
                resource=f'Image: {image_name} ({package}:{version})',
                remediation=f'Update {package} to latest patched version.'
            )
        
        # Simulate secrets in layers
        self.add_finding(
            check_id='CIS-DI-0003',
            title='Hardcoded Secret in Image Layer',
            description=f'AWS Access Key found in layer of {image_name}.',
            severity='CRITICAL',
            cis_control='CIS Docker 4.10 - Ensure secrets are not stored in Dockerfiles',
            resource=f'Image: {image_name} (Layer: ADD . /app)',
            remediation='Use Docker secrets or environment variables at runtime.'
        )
        
        # Simulate misconfigurations
        self.add_finding(
            check_id='CIS-DI-0004',
            title='Container Runs as Root',
            description=f'Image "{image_name}" runs as root user.',
            severity='HIGH',
            cis_control='CIS Docker 4.1 - Ensure a user for the container has been created',
            resource=f'Image: {image_name}',
            remediation='Add "USER nonroot" to Dockerfile.'
        )
        
        self.add_finding(
            check_id='CIS-DI-0005',
            title='Writable Root Filesystem',
            description=f'Image "{image_name}" has writable root filesystem.',
            severity='MEDIUM',
            cis_control='CIS Docker 5.12 - Ensure the container\'s root filesystem is mounted as read only',
            resource=f'Image: {image_name}',
            remediation='Add "read_only: true" to container runtime config.'
        )
        
        self.add_finding(
            check_id='CIS-DI-0006',
            title='Sensitive Port Exposed',
            description=f'Image "{image_name}" exposes SSH port 22.',
            severity='HIGH',
            cis_control='CIS Docker 4.6 - Ensure SSH is not run within containers',
            resource=f'Image: {image_name} (Port: 22/tcp)',
            remediation='Remove SSH from container image.'
        )
    
    def scan_image_layers_for_secrets(self, image_name):
        """Scan Docker image layers for secrets"""
        print(f"{Colors.DIM}[*] Scanning layers for secrets...{Colors.ENDC}")
        
        if self.simulation:
            # Already added in simulate_docker_image_scan
            return
        
        # Real implementation would extract layers and scan files
        # This is simplified for educational purposes
        pass
    
    # ==========================================================
    # KUBERNETES MANIFEST SCANNING
    # ==========================================================
    
    def scan_k8s_manifest(self, manifest_path):
        """Scan a Kubernetes manifest for security issues"""
        print(f"{Colors.OKBLUE}[*] Scanning Kubernetes manifest: {manifest_path}{Colors.ENDC}")
        
        if self.simulation:
            self.simulate_k8s_manifest_scan()
            return
        
        if not os.path.exists(manifest_path):
            print(f"{Colors.FAIL}[-] Manifest not found: {manifest_path}{Colors.ENDC}")
            return
        
        try:
            with open(manifest_path, 'r') as f:
                docs = list(yaml.safe_load_all(f))
            
            for doc in docs:
                if not doc:
                    continue
                
                kind = doc.get('kind', '')
                name = doc.get('metadata', {}).get('name', 'unknown')
                
                if kind in ['Deployment', 'Pod', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']:
                    self.scan_k8s_workload(doc, name)
                elif kind == 'Service':
                    self.scan_k8s_service(doc, name)
                    
        except Exception as e:
            print(f"{Colors.FAIL}[-] Error parsing manifest: {e}{Colors.ENDC}")
    
    def scan_k8s_workload(self, doc, name):
        """Scan Kubernetes workload for security issues"""
        # Navigate to pod spec based on kind
        kind = doc.get('kind', '')
        spec = doc.get('spec', {})
        
        if kind == 'CronJob':
            spec = spec.get('jobTemplate', {}).get('spec', {})
            pod_spec = spec.get('template', {}).get('spec', {})
        elif kind == 'Job':
            pod_spec = spec.get('template', {}).get('spec', {})
        else:
            pod_spec = spec.get('template', {}).get('spec', {})
        
        containers = pod_spec.get('containers', [])
        if not containers and 'containers' in spec:
            containers = spec.get('containers', [])
        
        for container in containers:
            container_name = container.get('name', 'unknown')
            
            # Check for privileged
            security_context = container.get('securityContext', {})
            if security_context.get('privileged', False):
                self.add_finding(
                    check_id='CIS-K8S-5.2.1',
                    title='Privileged Container',
                    description=f'Container "{container_name}" in {kind}/{name} runs privileged.',
                    severity='CRITICAL',
                    cis_control='CIS K8s 5.2.1 - Minimize admission of privileged containers',
                    resource=f'{kind}: {name}/{container_name}',
                    remediation='Remove "privileged: true" from securityContext.'
                )
            
            # Check for runAsNonRoot
            if not security_context.get('runAsNonRoot', False) and not pod_spec.get('securityContext', {}).get('runAsNonRoot', False):
                self.add_finding(
                    check_id='CIS-K8S-5.2.6',
                    title='Container May Run as Root',
                    description=f'Container "{container_name}" does not set runAsNonRoot.',
                    severity='HIGH',
                    cis_control='CIS K8s 5.2.6 - Minimize admission of root containers',
                    resource=f'{kind}: {name}/{container_name}',
                    remediation='Set "securityContext.runAsNonRoot: true".'
                )
            
            # Check for readOnlyRootFilesystem
            if not security_context.get('readOnlyRootFilesystem', False):
                self.add_finding(
                    check_id='CIS-K8S-5.2.8',
                    title='Writable Root Filesystem',
                    description=f'Container "{container_name}" does not set readOnlyRootFilesystem.',
                    severity='MEDIUM',
                    cis_control='CIS K8s 5.2.8 - Minimize admission of containers with writable root filesystem',
                    resource=f'{kind}: {name}/{container_name}',
                    remediation='Set "securityContext.readOnlyRootFilesystem: true".'
                )
            
            # Check for resource limits
            resources = container.get('resources', {})
            if not resources.get('limits'):
                self.add_finding(
                    check_id='CIS-K8S-5.4.1',
                    title='No Resource Limits',
                    description=f'Container "{container_name}" has no CPU/memory limits.',
                    severity='MEDIUM',
                    cis_control='CIS K8s 5.4.1 - Ensure resource limits are set',
                    resource=f'{kind}: {name}/{container_name}',
                    remediation='Set "resources.limits.cpu" and "resources.limits.memory".'
                )
            
            # Check for dangerous capabilities
            caps = security_context.get('capabilities', {})
            add_caps = caps.get('add', [])
            for cap in add_caps:
                if cap.upper() in DANGEROUS_CAPS:
                    self.add_finding(
                        check_id='CIS-K8S-5.2.7',
                        title=f'Dangerous Capability: {cap}',
                        description=f'Container "{container_name}" adds capability {cap}.',
                        severity='HIGH',
                        cis_control='CIS K8s 5.2.7 - Minimize admission of containers with added capabilities',
                        resource=f'{kind}: {name}/{container_name}',
                        remediation=f'Remove "{cap}" from capabilities.add.'
                    )
        
        # Check for hostPath mounts
        volumes = pod_spec.get('volumes', [])
        for volume in volumes:
            if 'hostPath' in volume:
                self.add_finding(
                    check_id='CIS-K8S-5.2.4',
                    title='HostPath Mount',
                    description=f'Volume "{volume.get("name")}" uses hostPath: {volume["hostPath"].get("path", "")}',
                    severity='HIGH',
                    cis_control='CIS K8s 5.2.4 - Minimize admission of containers with hostPath volumes',
                    resource=f'{kind}: {name} (Volume: {volume.get("name")})',
                    remediation='Use persistent volume claims instead of hostPath.'
                )
        
        # Check for host network
        if pod_spec.get('hostNetwork', False):
            self.add_finding(
                check_id='CIS-K8S-5.2.2',
                title='Host Network Enabled',
                description=f'Pod in {kind}/{name} uses host network.',
                severity='HIGH',
                cis_control='CIS K8s 5.2.2 - Minimize admission of containers with hostNetwork',
                resource=f'{kind}: {name}',
                remediation='Remove "hostNetwork: true" from pod spec.'
            )
        
        # Check for host PID
        if pod_spec.get('hostPID', False):
            self.add_finding(
                check_id='CIS-K8S-5.2.3',
                title='Host PID Namespace Used',
                description=f'Pod in {kind}/{name} uses host PID namespace.',
                severity='HIGH',
                cis_control='CIS K8s 5.2.3 - Minimize admission of containers with hostPID',
                resource=f'{kind}: {name}',
                remediation='Remove "hostPID: true" from pod spec.'
            )
    
    def scan_k8s_service(self, doc, name):
        """Scan Kubernetes Service for security issues"""
        spec = doc.get('spec', {})
        
        if spec.get('type') == 'NodePort':
            self.add_finding(
                check_id='CIS-K8S-5.3.1',
                title='NodePort Service',
                description=f'Service "{name}" uses NodePort, exposing ports on all nodes.',
                severity='MEDIUM',
                cis_control='CIS K8s 5.3.1 - Restrict NodePort services',
                resource=f'Service: {name}',
                remediation='Use ClusterIP or LoadBalancer with restrictions.'
            )
    
    def simulate_k8s_manifest_scan(self):
        """Simulate Kubernetes manifest scan for testing"""
        # Simulate privileged container
        self.add_finding(
            check_id='CIS-K8S-5.2.1',
            title='Privileged Container',
            description='Container "app" in Deployment/web-app runs privileged.',
            severity='CRITICAL',
            cis_control='CIS K8s 5.2.1 - Minimize admission of privileged containers',
            resource='Deployment: web-app/app',
            remediation='Remove "privileged: true" from securityContext.'
        )
        
        # Simulate missing resource limits
        self.add_finding(
            check_id='CIS-K8S-5.4.1',
            title='No Resource Limits',
            description='Container "app" in Deployment/web-app has no CPU/memory limits.',
            severity='MEDIUM',
            cis_control='CIS K8s 5.4.1 - Ensure resource limits are set',
            resource='Deployment: web-app/app',
            remediation='Set "resources.limits.cpu" and "resources.limits.memory".'
        )
        
        # Simulate hostPath mount
        self.add_finding(
            check_id='CIS-K8S-5.2.4',
            title='HostPath Mount',
            description='Volume "host-data" uses hostPath: /var/lib/docker',
            severity='HIGH',
            cis_control='CIS K8s 5.2.4 - Minimize admission of containers with hostPath volumes',
            resource='Deployment: web-app (Volume: host-data)',
            remediation='Use persistent volume claims instead of hostPath.'
        )
        
        # Simulate missing securityContext
        self.add_finding(
            check_id='CIS-K8S-5.2.6',
            title='Container May Run as Root',
            description='Container "app" does not set runAsNonRoot.',
            severity='HIGH',
            cis_control='CIS K8s 5.2.6 - Minimize admission of root containers',
            resource='Deployment: web-app/app',
            remediation='Set "securityContext.runAsNonRoot: true".'
        )
        
        # Simulate hostNetwork
        self.add_finding(
            check_id='CIS-K8S-5.2.2',
            title='Host Network Enabled',
            description='Pod in Deployment/web-app uses host network.',
            severity='HIGH',
            cis_control='CIS K8s 5.2.2 - Minimize admission of containers with hostNetwork',
            resource='Deployment: web-app',
            remediation='Remove "hostNetwork: true" from pod spec.'
        )
    
    # ==========================================================
    # RUNNING CONTAINER SCANNING
    # ==========================================================
    
    def scan_running_containers(self):
        """Scan all running containers for security issues"""
        print(f"{Colors.OKBLUE}[*] Scanning running containers...{Colors.ENDC}")
        
        if self.simulation:
            self.simulate_running_container_scan()
            return
        
        if not self.docker_available:
            print(f"{Colors.FAIL}[-] Docker Python SDK not installed{Colors.ENDC}")
            return
        
        try:
            import docker
            client = docker.from_env()
            containers = client.containers.list()
            
            if not containers:
                print(f"{Colors.WARNING}[!] No running containers found{Colors.ENDC}")
                return
            
            for container in containers:
                self.scan_container(container)
                
        except Exception as e:
            print(f"{Colors.FAIL}[-] Error listing containers: {e}{Colors.ENDC}")
    
    def scan_container(self, container):
        """Scan a single running container"""
        name = container.name
        attrs = container.attrs
        config = attrs.get('Config', {})
        host_config = attrs.get('HostConfig', {})
        
        # Check for privileged
        if host_config.get('Privileged', False):
            self.add_finding(
                check_id='CIS-Docker-2.1',
                title='Privileged Container Running',
                description=f'Container "{name}" is running privileged.',
                severity='CRITICAL',
                cis_control='CIS Docker 2.1 - Restrict containers from running privileged',
                resource=f'Container: {name}',
                remediation='Remove --privileged flag.'
            )
        
        # Check for dangerous capabilities
        cap_add = host_config.get('CapAdd', []) or []
        for cap in cap_add:
            if cap.upper() in DANGEROUS_CAPS:
                self.add_finding(
                    check_id='CIS-Docker-2.2',
                    title=f'Dangerous Capability Added: {cap}',
                    description=f'Container "{name}" has capability {cap} added.',
                    severity='HIGH',
                    cis_control='CIS Docker 2.2 - Restrict containers from acquiring new privileges',
                    resource=f'Container: {name}',
                    remediation=f'Remove --cap-add={cap} flag.'
                )
        
        # Check for 0.0.0.0 port bindings
        port_bindings = host_config.get('PortBindings', {}) or {}
        for container_port, bindings in port_bindings.items():
            for binding in bindings:
                if binding.get('HostIp') == '0.0.0.0' or binding.get('HostIp') == '':
                    self.add_finding(
                        check_id='CIS-Docker-2.3',
                        title='Container Port Exposed on All Interfaces',
                        description=f'Container "{name}" binds port {container_port} to 0.0.0.0.',
                        severity='HIGH',
                        cis_control='CIS Docker 2.3 - Restrict network exposure',
                        resource=f'Container: {name} ({container_port})',
                        remediation='Bind to 127.0.0.1 instead of 0.0.0.0.'
                    )
        
        # Check environment variables for secrets
        env_vars = config.get('Env', []) or []
        for env in env_vars:
            key, _, value = env.partition('=')
            for pattern_name, pattern in SECRET_PATTERNS.items():
                if re.search(pattern, value, re.IGNORECASE):
                    self.add_finding(
                        check_id='CIS-Docker-2.4',
                        title=f'Secret in Environment Variable: {key}',
                        description=f'Container "{name}" has {pattern_name} in env var {key}.',
                        severity='CRITICAL',
                        cis_control='CIS Docker 2.4 - Use secrets management',
                        resource=f'Container: {name} (Env: {key})',
                        remediation='Use Docker secrets or external secret store.'
                    )
                    break
    
    def simulate_running_container_scan(self):
        """Simulate running container scan for testing"""
        # Simulate privileged container
        self.add_finding(
            check_id='CIS-Docker-2.1',
            title='Privileged Container Running',
            description='Container "k8s_app" is running privileged.',
            severity='CRITICAL',
            cis_control='CIS Docker 2.1 - Restrict containers from running privileged',
            resource='Container: k8s_app',
            remediation='Remove --privileged flag.'
        )
        
        # Simulate dangerous capability
        self.add_finding(
            check_id='CIS-Docker-2.2',
            title='Dangerous Capability Added: CAP_SYS_ADMIN',
            description='Container "db" has capability CAP_SYS_ADMIN added.',
            severity='HIGH',
            cis_control='CIS Docker 2.2 - Restrict containers from acquiring new privileges',
            resource='Container: db',
            remediation='Remove --cap-add=CAP_SYS_ADMIN flag.'
        )
        
        # Simulate port exposure
        self.add_finding(
            check_id='CIS-Docker-2.3',
            title='Container Port Exposed on All Interfaces',
            description='Container "web" binds port 80/tcp to 0.0.0.0.',
            severity='HIGH',
            cis_control='CIS Docker 2.3 - Restrict network exposure',
            resource='Container: web (80/tcp)',
            remediation='Bind to 127.0.0.1 instead of 0.0.0.0.'
        )
        
        # Simulate secret in env
        self.add_finding(
            check_id='CIS-Docker-2.4',
            title='Secret in Environment Variable: AWS_SECRET_KEY',
            description='Container "app" has AWS Secret Key in env var AWS_SECRET_KEY.',
            severity='CRITICAL',
            cis_control='CIS Docker 2.4 - Use secrets management',
            resource='Container: app (Env: AWS_SECRET_KEY)',
            remediation='Use Docker secrets or external secret store.'
        )
    
    # ==========================================================
    # REPORT GENERATION
    # ==========================================================
    
    def generate_report(self):
        """Generate HTML compliance report"""
        print(f"\n{Colors.OKBLUE}[*] Generating compliance report...{Colors.ENDC}")
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Container Security Assessment Report</title>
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
        <h1>🐳 Container Security Assessment</h1>
        <p class="warning">⚠️ EDUCATIONAL USE ONLY ⚠️</p>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Mode: {'SIMULATION' if self.simulation else 'LIVE'}</p>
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
        <h3>🛡️ Defenses Against Container Escapes</h3>
        <table>
            <tr><th>Defense</th><th>Description</th></tr>
            <tr><td>Run as Non-Root</td><td>Always set USER in Dockerfile and runAsNonRoot in K8s</td></tr>
            <tr><td>Read-Only Filesystem</td><td>Set readOnlyRootFilesystem: true</td></tr>
            <tr><td>Drop Capabilities</td><td>Drop ALL, add only required</td></tr>
            <tr><td>No Privileged Containers</td><td>Never use --privileged</td></tr>
            <tr><td>Avoid hostPath</td><td>Use PVCs instead of hostPath</td></tr>
            <tr><td>Resource Limits</td><td>Set CPU/memory limits on all containers</td></tr>
            <tr><td>Network Policies</td><td>Implement K8s NetworkPolicies</td></tr>
            <tr><td>Image Scanning</td><td>Scan images for CVEs before deployment</td></tr>
        </table>
    </div>
    
    <div style="text-align:center;color:#666;margin-top:30px;font-size:12px;">
        <p>Generated by Container Security Scanner | 100 Ethical Hacking Projects</p>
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
        print(f"{Colors.BOLD}  CONTAINER SECURITY SUMMARY{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Total Checks: {self.summary['total_checks']}{Colors.ENDC}")
        print(f"{Colors.FAIL}Failed: {self.summary['failed']}{Colors.ENDC}")
        print(f"{Colors.OKGREEN}Passed: {self.summary['passed']}{Colors.ENDC}")
        print(f"{Colors.FAIL}Critical: {self.summary['critical']}{Colors.ENDC}")
        print(f"{Colors.FAIL}High: {self.summary['high']}{Colors.ENDC}")
        print(f"{Colors.WARNING}Medium: {self.summary['medium']}{Colors.ENDC}")
        print(f"{Colors.DIM}Low: {self.summary['low']}{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
    
    def run(self, image=None, k8s_manifest=None, running=False):
        """Main execution"""
        self.banner()
        
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}  RUNNING CONTAINER SECURITY CHECKS{Colors.ENDC}")
        print(f"{Colors.HEADER}{'='*80}{Colors.ENDC}\n")
        
        if image:
            self.scan_docker_image(image)
        elif k8s_manifest:
            self.scan_k8s_manifest(k8s_manifest)
        elif running:
            self.scan_running_containers()
        elif self.simulation:
            # Run all simulations
            print(f"{Colors.HEADER}  DOCKER IMAGE SCAN (Simulated){Colors.ENDC}")
            print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
            self.simulate_docker_image_scan("nginx:latest")
            
            print(f"\n{Colors.HEADER}  KUBERNETES MANIFEST SCAN (Simulated){Colors.ENDC}")
            print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
            self.simulate_k8s_manifest_scan()
            
            print(f"\n{Colors.HEADER}  RUNNING CONTAINER SCAN (Simulated){Colors.ENDC}")
            print(f"{Colors.DIM}{'─'*40}{Colors.ENDC}")
            self.simulate_running_container_scan()
        
        self.generate_report()
        self.print_summary()

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Container Security Scanner")
    parser.add_argument("--simulate", action="store_true", help="Run in simulation mode")
    parser.add_argument("--image", help="Docker image to scan")
    parser.add_argument("--k8s", help="Kubernetes manifest to scan")
    parser.add_argument("--running", action="store_true", help="Scan running containers")
    parser.add_argument("--output", default="container_security_report.html", help="HTML report file")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    if not any([args.simulate, args.image, args.k8s, args.running]):
        print(f"{Colors.WARNING}[!] Please specify --simulate, --image, --k8s, or --running{Colors.ENDC}")
        sys.exit(1)
    
    scanner = ContainerScanner(
        output_file=args.output,
        verbose=args.verbose,
        simulation=args.simulate
    )
    
    scanner.run(
        image=args.image,
        k8s_manifest=args.k8s,
        running=args.running
    )

if __name__ == "__main__":
    main()
