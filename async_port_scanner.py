#!/usr/bin/env python3
"""
junior Async Port Scanner - Professional Grade Network Scanner
A modular, high-performance asynchronous port scanner with advanced capabilities
for security professionals and penetration testers.
"""

import asyncio
import socket
import sys
import json
import csv
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import List, Tuple, Optional, Dict, Any, Union
import argparse
import ssl
import re
import random
import os
import subprocess
import ipaddress
from concurrent.futures import ThreadPoolExecutor
import time
import hashlib
import base64
import struct
from pathlib import Path
import logging

# Third-party imports
try:
    from scapy.all import IP, TCP, sr1, RandShort, send
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not available. Some features will be disabled.")

try:
    import nmap  # Fixed import from python_nmap to nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    print("[!] python-nmap not available. Nmap integration will be disabled.")

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False
    print("[!] aiohttp not available. HTTP vulnerability scanning will be limited.")

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ServiceDetector:
    """Detects services based on banners and port numbers"""
    
    SERVICE_SIGNATURES = {
        21: {"name": "FTP", "regex": r"220.*FTP", "detection": "banner"},
        22: {"name": "SSH", "regex": r"SSH-.*", "detection": "banner"},
        23: {"name": "Telnet", "regex": r".*\r?\n.*Login:", "detection": "banner"},
        25: {"name": "SMTP", "regex": r"220.*SMTP|ESMTP", "detection": "banner"},
        53: {"name": "DNS", "regex": None, "detection": "port"},
        80: {"name": "HTTP", "regex": r"HTTP/.*", "detection": "banner"},
        110: {"name": "POP3", "regex": r"\+OK.*POP3", "detection": "banner"},
        143: {"name": "IMAP", "regex": r"\* OK.*IMAP", "detection": "banner"},
        443: {"name": "HTTPS", "regex": None, "detection": "port"},
        993: {"name": "IMAPS", "regex": None, "detection": "port"},
        995: {"name": "POP3S", "regex": None, "detection": "port"},
        1433: {"name": "MSSQL", "regex": None, "detection": "port"},
        3306: {"name": "MySQL", "regex": r".*mysql", "detection": "banner"},
        3389: {"name": "RDP", "regex": None, "detection": "port"},
        5432: {"name": "PostgreSQL", "regex": None, "detection": "port"},
        5900: {"name": "VNC", "regex": r"RFB.*", "detection": "banner"},
        6379: {"name": "Redis", "regex": None, "detection": "port"},
        8080: {"name": "HTTP-Alt", "regex": r"HTTP/.*", "detection": "banner"},
        8443: {"name": "HTTPS-Alt", "regex": None, "detection": "port"},
        9200: {"name": "Elasticsearch", "regex": None, "detection": "port"},
        27017: {"name": "MongoDB", "regex": None, "detection": "port"}
    }
    
    @classmethod
    def detect_service(cls, port: int, banner: str = "") -> Dict[str, str]:
        """Detect service based on port and banner"""
        if port in cls.SERVICE_SIGNATURES:
            service_info = cls.SERVICE_SIGNATURES[port]
            service_name = service_info["name"]
            
            if service_info["detection"] == "banner" and banner:
                if service_info["regex"] and re.search(service_info["regex"], banner, re.IGNORECASE):
                    return {"name": service_name, "confidence": "high", "banner": banner[:50]}
                else:
                    return {"name": service_name, "confidence": "medium", "banner": banner[:50]}
            else:
                return {"name": service_name, "confidence": "medium", "banner": banner[:50] if banner else ""}
        
        # Try to detect from banner alone
        if banner:
            if "HTTP" in banner:
                return {"name": "HTTP", "confidence": "medium", "banner": banner[:50]}
            elif "SSH" in banner:
                return {"name": "SSH", "confidence": "medium", "banner": banner[:50]}
            elif "FTP" in banner:
                return {"name": "FTP", "confidence": "medium", "banner": banner[:50]}
            elif "mysql" in banner.lower():
                return {"name": "MySQL", "confidence": "medium", "banner": banner[:50]}
            elif "redis" in banner.lower():
                return {"name": "Redis", "confidence": "medium", "banner": banner[:50]}
        
        return {"name": "unknown", "confidence": "low", "banner": banner[:50] if banner else ""}

class VulnerabilityDetector:
    """Detects potential vulnerabilities based on service and version"""
    
    VULN_DB = {
        "SSH": {
            "1.99": {"cve": "CVE-1999-0518", "severity": "high", "desc": "SSH version 1 vulnerabilities"},
            "2.0": {"cve": "CVE-2001-0572", "severity": "medium", "desc": "SSH-2.0 protocol vulnerabilities"},
        },
        "HTTP": {
            "Apache/2.4.49": {"cve": "CVE-2021-41773", "severity": "high", "desc": "Apache 2.4.49 path traversal"},
            "nginx/1.18.0": {"cve": "CVE-2021-23017", "severity": "medium", "desc": "nginx resolver vulnerability"},
        },
        "FTP": {
            "vsftpd 2.3.4": {"cve": "CVE-2011-2523", "severity": "high", "desc": "vsftpd backdoor"},
        },
        "OpenSSH": {
            "7.4": {"cve": "CVE-2018-15473", "severity": "medium", "desc": "OpenSSH user enumeration"},
        }
    }
    
    @classmethod
    def check_vulnerabilities(cls, service_name: str, version: str = "") -> List[Dict[str, str]]:
        """Check for known vulnerabilities based on service and version"""
        vulnerabilities = []
        
        if service_name in cls.VULN_DB and version:
            for vuln_version, vuln_info in cls.VULN_DB[service_name].items():
                if vuln_version in version:
                    vulnerabilities.append(vuln_info)
        
        return vulnerabilities

class AsyncPortScanner:
    """Professional-grade asynchronous port scanner with advanced features"""
    
    def __init__(self, targets: List[str], ports: List[int], timeout: float = 2.0, 
                 max_concurrency: int = 100, verbose: bool = False, 
                 stealth: bool = False, output_format: str = "text",
                 detect_versions: bool = True, vuln_check: bool = False,
                 script_scan: bool = False):
        self.targets = targets
        self.ports = ports
        self.timeout = timeout
        self.max_concurrency = max_concurrency
        self.verbose = verbose
        self.stealth = stealth
        self.output_format = output_format
        self.detect_versions = detect_versions
        self.vuln_check = vuln_check
        self.script_scan = script_scan
        self.open_ports = {}  # target -> list of open ports
        self.service_info = {}  # target -> port -> service info
        self.vulnerabilities = {}  # target -> port -> vulnerabilities
        self.scan_start_time = None
        self.scan_end_time = None
        
        # For script scanning
        self.script_results = {}  # target -> port -> script results
        
        # Load scripts if script scanning is enabled
        self.scripts = self._load_scripts() if script_scan else {}
    
    def _load_scripts(self) -> Dict[str, Dict[str, str]]:
        """Load NSE-like scripts for service detection and vulnerability scanning"""
        scripts = {}
        
        # HTTP scripts
        scripts["http-title"] = {
            "category": "discovery",
            "ports": [80, 443, 8080, 8443],
            "code": """
async def http_title_script(reader, writer, target, port):
    try:
        writer.write(b"GET / HTTP/1.1\\r\\nHost: " + target.encode() + b"\\r\\nUser-Agent: Mozilla/5.0\\r\\n\\r\\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(2048), timeout=5)
        response_str = response.decode('utf-8', errors='ignore')
        
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', response_str, re.IGNORECASE)
        if title_match:
            return {"title": title_match.group(1).strip()}
        return {}
    except:
        return {}
"""
        }
        
        scripts["http-robots"] = {
            "category": "discovery",
            "ports": [80, 443, 8080, 8443],
            "code": """
async def http_robots_script(reader, writer, target, port):
    try:
        writer.write(b"GET /robots.txt HTTP/1.1\\r\\nHost: " + target.encode() + b"\\r\\nUser-Agent: Mozilla/5.0\\r\\n\\r\\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(2048), timeout=5)
        response_str = response.decode('utf-8', errors='ignore')
        
        if "200 OK" in response_str and "Disallow:" in response_str:
            entries = re.findall(r'Disallow: ([^\\r\\n]+)', response_str)
            return {"robots_entries": entries}
        return {}
    except:
        return {}
"""
        }
        
        # SSH scripts
        scripts["ssh-hostkey"] = {
            "category": "discovery",
            "ports": [22],
            "code": """
async def ssh_hostkey_script(reader, writer, target, port):
    try:
        # Wait for SSH banner
        banner = await asyncio.wait_for(reader.read(1024), timeout=5)
        banner_str = banner.decode('utf-8', errors='ignore')
        
        if "SSH-" in banner_str:
            version = banner_str.split('\\n')[0]
            return {"ssh_version": version.strip()}
        return {}
    except:
        return {}
"""
        }
        
        # FTP scripts
        scripts["ftp-anon"] = {
            "category": "auth",
            "ports": [21],
            "code": """
async def ftp_anon_script(reader, writer, target, port):
    try:
        # Wait for FTP banner
        banner = await asyncio.wait_for(reader.read(1024), timeout=5)
        banner_str = banner.decode('utf-8', errors='ignore')
        
        if "220" in banner_str:
            # Try anonymous login
            writer.write(b"USER anonymous\\r\\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.read(1024), timeout=5)
            
            if "331" in response.decode('utf-8', errors='ignore'):
                writer.write(b"PASS anonymous@example.com\\r\\n")
                await writer.drain()
                response = await asyncio.wait_for(reader.read(1024), timeout=5)
                
                if "230" in response.decode('utf-8', errors='ignore'):
                    return {"anonymous_login": True}
        return {"anonymous_login": False}
    except:
        return {"anonymous_login": "unknown"}
"""
        }
        
        return scripts
    
    async def resolve_hostname(self, hostname: str) -> Optional[str]:
        """Resolve hostname to IP address"""
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            if self.verbose:
                print(f"[-] Could not resolve hostname: {hostname}")
            return None
    
    async def grab_banner(self, reader: asyncio.StreamReader, 
                         writer: asyncio.StreamWriter, target: str, port: int) -> Optional[str]:
        """Grab banner from an open port with timeout"""
        try:
            # Send different requests based on port type
            if port in [80, 8080, 8000, 8008]:
                # HTTP request
                writer.write(b"GET / HTTP/1.1\r\nHost: " + target.encode() + b"\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36\r\nAccept: */*\r\n\r\n")
            elif port == 443 or port == 8443:
                # HTTPS - we need to handle SSL
                try:
                    ssl_context = ssl.create_default_context()
                    ssl_context.check_hostname = False
                    ssl_context.verify_mode = ssl.CERT_NONE
                    
                    # Upgrade to SSL
                    transport = writer.get_extra_info('socket')
                    if transport:
                        ssl_socket = ssl_context.wrap_socket(transport, server_hostname=target)
                        writer = asyncio.StreamWriter(
                            ssl_socket, 
                            lambda: None, 
                            reader, 
                            asyncio.get_event_loop()
                        )
                        reader = asyncio.StreamReader(transport=ssl_socket)
                        
                        writer.write(b"GET / HTTP/1.1\r\nHost: " + target.encode() + b"\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36\r\nAccept: */*\r\n\r\n")
                except Exception as e:
                    if self.verbose:
                        print(f"[-] SSL error on port {port}: {str(e)}")
                    return None
            elif port == 21:
                # FTP - just wait for welcome message
                pass
            elif port == 22:
                # SSH - wait for banner
                pass
            elif port == 25:
                # SMTP - wait for welcome message
                pass
            elif port == 110:
                # POP3 - wait for welcome message
                pass
            else:
                # Generic request
                writer.write(b"GET / HTTP/1.1\r\nHost: " + target.encode() + b"\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
            
            # Ensure data is sent
            await writer.drain()
            
            # Read response with timeout
            try:
                banner = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)
                if banner:
                    # Decode and clean up the banner
                    banner_str = banner.decode('utf-8', errors='ignore')
                    # Remove control characters
                    banner_str = re.sub(r'[\x00-\x1F\x7F-\x9F]', '', banner_str)
                    # Return first 100 characters for better detection
                    return banner_str[:100]
            except asyncio.TimeoutError:
                if self.verbose:
                    print(f"[-] Timeout while reading banner from port {port}")
                return None
                
        except Exception as e:
            if self.verbose:
                print(f"[-] Error grabbing banner from port {port}: {str(e)}")
            return None
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except:
                pass
    
    async def run_script(self, script_name: str, reader: asyncio.StreamReader,
                        writer: asyncio.StreamWriter, target: str, port: int) -> Dict[str, Any]:
        """Run a specific script against a service"""
        if script_name not in self.scripts:
            return {}
        
        script = self.scripts[script_name]
        
        try:
            # Create a namespace for the script to run in
            namespace = {
                'asyncio': asyncio,
                're': re,
                'reader': reader,
                'writer': writer,
                'target': target,
                'port': port
            }
            
            # Execute the script code
            exec(script["code"], namespace)
            
            # Call the script function
            script_func = namespace.get(script_name.split('-')[0] + "_" + script_name.split('-')[1] + "_script")
            if script_func:
                result = await script_func(reader, writer, target, port)
                return result
            
            return {}
        except Exception as e:
            if self.verbose:
                print(f"[-] Error running script {script_name} on port {port}: {str(e)}")
            return {"error": str(e)}
    
    async def scan_port(self, target: str, port: int) -> Tuple[int, Optional[str], Dict[str, Any]]:
        """Scan a single port and grab its banner if open"""
        try:
            # Create connection with timeout
            future = asyncio.open_connection(target, port)
            reader, writer = await asyncio.wait_for(future, timeout=self.timeout)
            
            print(f"[+] Port {port}/TCP on {target} is OPEN")
            
            # Grab banner asynchronously
            banner = await self.grab_banner(reader, writer, target, port)
            
            # Detect service
            service_info = ServiceDetector.detect_service(port, banner or "")
            
            # Store service info
            if target not in self.service_info:
                self.service_info[target] = {}
            self.service_info[target][port] = service_info
            
            # Check for vulnerabilities if enabled
            vulnerabilities = []
            if self.vuln_check and "version" in service_info:
                vulnerabilities = VulnerabilityDetector.check_vulnerabilities(
                    service_info["name"], service_info.get("version", "")
                )
                if vulnerabilities and target not in self.vulnerabilities:
                    self.vulnerabilities[target] = {}
                self.vulnerabilities[target][port] = vulnerabilities
            
            # Run scripts if enabled
            script_results = {}
            if self.script_scan and port in [21, 22, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]:
                # Find applicable scripts for this port
                applicable_scripts = [name for name, script in self.scripts.items() 
                                     if port in script["ports"]]
                
                # Reconnect for each script to avoid interfering with each other
                for script_name in applicable_scripts:
                    try:
                        future = asyncio.open_connection(target, port)
                        script_reader, script_writer = await asyncio.wait_for(future, timeout=self.timeout)
                        result = await self.run_script(script_name, script_reader, script_writer, target, port)
                        if result:
                            script_results[script_name] = result
                            if self.verbose:
                                print(f"[+] Script {script_name} on port {port}: {result}")
                        
                        script_writer.close()
                        await script_writer.wait_closed()
                    except Exception as e:
                        if self.verbose:
                            print(f"[-] Error running script {script_name} on port {port}: {str(e)}")
            
            # Store script results
            if script_results and target not in self.script_results:
                self.script_results[target] = {}
            self.script_results[target][port] = script_results
            
            if self.verbose and banner:
                print(f"[+] Banner for port {port}: {banner}")
            
            return port, banner, service_info
            
        except (asyncio.TimeoutError, ConnectionRefusedError, 
                OSError, socket.error, asyncio.CancelledError):
            # Port is closed or connection failed
            return port, None, {}
        except Exception as e:
            if self.verbose:
                print(f"[-] Error scanning port {port}: {str(e)}")
            return port, None, {}
    
    async def stealth_scan_port(self, target: str, port: int) -> Tuple[int, bool]:
        """Stealth scan using SYN packets (requires Scapy)"""
        if not SCAPY_AVAILABLE:
            return await self.scan_port(target, port)
        
        try:
            # Randomize source port
            src_port = RandShort()
            
            # Create SYN packet
            ip_packet = IP(dst=target)
            tcp_packet = TCP(sport=src_port, dport=port, flags="S")
            
            # Send packet and receive response
            response = sr1(ip_packet/tcp_packet, timeout=self.timeout, verbose=0)
            
            if response:
                # Check if response has SYN+ACK flag
                if response.haslayer(TCP) and response.getlayer(TCP).flags == 0x12:
                    # Send RST to close the connection
                    rst_packet = IP(dst=target)/TCP(sport=src_port, dport=port, flags="R")
                    send(rst_packet, verbose=0)
                    return port, True
            
            return port, False
        except Exception as e:
            if self.verbose:
                print(f"[-] Error in stealth scan of port {port}: {str(e)}")
            return port, False
    
    async def scan_target(self, target: str) -> Dict[int, Dict[str, Any]]:
        """Scan all ports on a single target"""
        if self.verbose:
            print(f"[*] Starting scan on {target}")
        
        # Resolve hostname if needed
        ip = await self.resolve_hostname(target)
        if not ip:
            print(f"[-] Could not resolve {target}")
            return {}
        
        target = ip  # Use IP for scanning
        
        # Store open ports for this target
        self.open_ports[target] = []
        
        # Create semaphore to limit concurrency
        semaphore = asyncio.Semaphore(self.max_concurrency)
        
        async def scan_with_semaphore(port):
            async with semaphore:
                if self.stealth and SCAPY_AVAILABLE:
                    port, is_open = await self.stealth_scan_port(target, port)
                    if is_open:
                        self.open_ports[target].append(port)
                        # Get banner and service info
                        return await self.scan_port(target, port)
                    return port, None, {}
                else:
                    result = await self.scan_port(target, port)
                    if result[1]:  # If banner exists, port is open
                        self.open_ports[target].append(port)
                    return result
        
        # Create tasks for all ports
        tasks = [scan_with_semaphore(port) for port in self.ports]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results
        for result in results:
            if isinstance(result, tuple) and len(result) == 3:
                port, banner, service_info = result
                # Results already stored in scan_port method
        
        return self.service_info.get(target, {})
    
    async def scan_targets(self) -> Dict[str, Dict[int, Dict[str, Any]]]:
        """Scan all targets"""
        self.scan_start_time = datetime.now()
        
        # Create tasks for all targets
        tasks = [self.scan_target(target) for target in self.targets]
        await asyncio.gather(*tasks, return_exceptions=True)
        
        self.scan_end_time = datetime.now()
        return self.service_info
    
    def print_results(self) -> None:
        """Print scan results in the specified format"""
        if self.output_format == "json":
            self.print_json_results()
        elif self.output_format == "xml":
            self.print_xml_results()
        elif self.output_format == "csv":
            self.print_csv_results()
        else:
            self.print_text_results()
    
    def print_text_results(self) -> None:
        """Print scan results in text format"""
        print("\n" + "="*60)
        print("Venice Async Port Scanner - Scan Results")
        print("="*60)
        
        for target in self.targets:
            ip = target
            if target not in self.open_ports:
                print(f"\nTarget: {target} - No open ports found")
                continue
            
            print(f"\nTarget: {target}")
            print(f"IP: {ip}")
            
            if not self.open_ports[target]:
                print("No open ports found.")
            else:
                print(f"Open ports: {len(self.open_ports[target])}")
                print("-" * 60)
                print(f"{'PORT':<8} {'STATE':<8} {'SERVICE':<15} {'BANNER':<50} {'VULNS':<10}")
                print("-" * 60)
                
                for port in sorted(self.open_ports[target]):
                    service_info = self.service_info.get(target, {}).get(port, {})
                    service_name = service_info.get("name", "unknown")
                    banner = service_info.get("banner", "")
                    
                    # Check for vulnerabilities
                    vuln_count = 0
                    if target in self.vulnerabilities and port in self.vulnerabilities[target]:
                        vuln_count = len(self.vulnerabilities[target][port])
                    
                    vuln_str = f"{vuln_count} vuln" if vuln_count > 0 else ""
                    
                    print(f"{port}/tcp{'':<3} {'open':<8} {service_name:<15} {banner:<50} {vuln_str:<10}")
                    
                    # Print script results if available
                    if target in self.script_results and port in self.script_results[target]:
                        for script_name, result in self.script_results[target][port].items():
                            print(f"  |_ {script_name}: {result}")
                
                # Print detailed vulnerability information
                if target in self.vulnerabilities:
                    print("\nVulnerabilities:")
                    print("-" * 60)
                    for port, vulns in self.vulnerabilities[target].items():
                        for vuln in vulns:
                            print(f"Port {port}/tcp - {vuln['cve']} ({vuln['severity']}): {vuln['desc']}")
        
        print("="*60)
        print(f"Scan started: {self.scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Scan completed: {self.scan_end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Scan duration: {(self.scan_end_time - self.scan_start_time).total_seconds():.2f} seconds")
        print("="*60)
    
    def print_json_results(self) -> None:
        """Print scan results in JSON format"""
        results = {
            "scanner": "Venice Async Port Scanner",
            "scan_start": self.scan_start_time.isoformat(),
            "scan_end": self.scan_end_time.isoformat(),
            "scan_duration": (self.scan_end_time - self.scan_start_time).total_seconds(),
            "targets": []
        }
        
        for target in self.targets:
            target_data = {
                "host": target,
                "open_ports": [],
                "vulnerabilities": []
            }
            
            if target in self.open_ports:
                for port in sorted(self.open_ports[target]):
                    service_info = self.service_info.get(target, {}).get(port, {})
                    
                    port_data = {
                        "port": port,
                        "protocol": "tcp",
                        "state": "open",
                        "service": service_info.get("name", "unknown"),
                        "banner": service_info.get("banner", ""),
                        "confidence": service_info.get("confidence", "low")
                    }
                    
                    # Add script results
                    if target in self.script_results and port in self.script_results[target]:
                        port_data["scripts"] = self.script_results[target][port]
                    
                    target_data["open_ports"].append(port_data)
                
                # Add vulnerabilities
                if target in self.vulnerabilities:
                    for port, vulns in self.vulnerabilities[target].items():
                        for vuln in vulns:
                            target_data["vulnerabilities"].append({
                                "port": port,
                                "cve": vuln["cve"],
                                "severity": vuln["severity"],
                                "description": vuln["desc"]
                            })
            
            results["targets"].append(target_data)
        
        print(json.dumps(results, indent=2))
    
    def print_xml_results(self) -> None:
        """Print scan results in XML format"""
        root = ET.Element("nmaprun")
        root.set("scanner", "Venice Async Port Scanner")
        root.set("start", str(int(self.scan_start_time.timestamp())))
        root.set("startstr", self.scan_start_time.isoformat())
        
        run_stats = ET.SubElement(root, "runstats")
        finished = ET.SubElement(run_stats, "finished")
        finished.set("time", str(int(self.scan_end_time.timestamp())))
        finished.set("timestr", self.scan_end_time.isoformat())
        finished.set("elapsed", str((self.scan_end_time - self.scan_start_time).total_seconds()))
        
        hosts = ET.SubElement(root, "hosts")
        
        for target in self.targets:
            host = ET.SubElement(hosts, "host")
            host.set("starttime", str(int(self.scan_start_time.timestamp())))
            host.set("endtime", str(int(self.scan_end_time.timestamp())))
            
            address = ET.SubElement(host, "address")
            address.set("addr", target)
            address.set("addrtype", "ipv4")
            
            hostnames = ET.SubElement(host, "hostnames")
            hostname = ET.SubElement(hostnames, "hostname")
            hostname.set("name", target)
            hostname.set("type", "user")
            
            ports = ET.SubElement(host, "ports")
            
            if target in self.open_ports:
                for port in sorted(self.open_ports[target]):
                    service_info = self.service_info.get(target, {}).get(port, {})
                    
                    port_elem = ET.SubElement(ports, "port")
                    port_elem.set("protocol", "tcp")
                    port_elem.set("portid", str(port))
                    
                    state = ET.SubElement(port_elem, "state")
                    state.set("state", "open")
                    
                    service = ET.SubElement(port_elem, "service")
                    service.set("name", service_info.get("name", "unknown"))
                    service.set("banner", service_info.get("banner", ""))
                    service.set("method", "banner")
                    
                    # Add script results
                    if target in self.script_results and port in self.script_results[target]:
                        for script_name, result in self.script_results[target][port].items():
                            script = ET.SubElement(port_elem, "script")
                            script.set("id", script_name)
                            script.set("output", str(result))
        
        print(ET.tostring(root, encoding="unicode"))
    
    def print_csv_results(self) -> None:
        """Print scan results in CSV format"""
        print("target,port,protocol,state,service,banner,confidence,vulnerabilities")
        
        for target in self.targets:
            if target in self.open_ports:
                for port in sorted(self.open_ports[target]):
                    service_info = self.service_info.get(target, {}).get(port, {})
                    service_name = service_info.get("name", "unknown")
                    banner = service_info.get("banner", "")
                    confidence = service_info.get("confidence", "low")
                    
                    # Check for vulnerabilities
                    vulns = ""
                    if target in self.vulnerabilities and port in self.vulnerabilities[target]:
                        vuln_list = [f"{v['cve']}({v['severity']})" for v in self.vulnerabilities[target][port]]
                        vulns = ";".join(vuln_list)
                    
                    print(f"{target},{port},tcp,open,{service_name},\"{banner}\",{confidence},\"{vulns}\"")
    
    def save_results(self, filename: str) -> None:
        """Save scan results to a file"""
        with open(filename, "w") as f:
            # Redirect print output to file
            import sys
            original_stdout = sys.stdout
            sys.stdout = f
            
            try:
                self.print_results()
            finally:
                sys.stdout = original_stdout
        
        print(f"Results saved to {filename}")
    
    def run_nmap_scan(self, target: str, ports: str) -> Dict[str, Any]:
        """Run Nmap scan if available"""
        if not NMAP_AVAILABLE:
            return {}
        
        try:
            nm =nmap.PortScanner()
            scan_result = nm.scan(target, ports, arguments="-sV -O")
            return scan_result
        except Exception as e:
            if self.verbose:
                print(f"[-] Error running Nmap scan: {str(e)}")
            return {}

def parse_ports(port_arg: str) -> List[int]:
    """Parse port specifications like '80,443,8000-8100'"""
    ports = []
    try:
        for part in port_arg.split(','):
            if '-' in part:
                start, end = part.split('-', 1)
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(part))
        return ports
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid port specification: {port_arg}")

def parse_targets(target_arg: str) -> List[str]:
    """Parse target specifications including CIDR notation"""
    targets = []
    
    try:
        # Check if it's a CIDR notation
        if '/' in target_arg:
            network = ipaddress.ip_network(target_arg, strict=False)
            targets = [str(ip) for ip in network.hosts()]
        # Check if it's a range like 192.168.1.1-192.168.1.100
        elif '-' in target_arg and '.' in target_arg:
            start_ip, end_ip = target_arg.split('-', 1)
            start = ipaddress.IPv4Address(start_ip.strip())
            end = ipaddress.IPv4Address(end_ip.strip())
            
            for ip_int in range(int(start), int(end) + 1):
                targets.append(str(ipaddress.IPv4Address(ip_int)))
        else:
            # Single IP or hostname
            targets.append(target_arg)
        
        return targets
    except Exception as e:
        raise argparse.ArgumentTypeError(f"Invalid target specification: {target_arg}")

def main():
    parser = argparse.ArgumentParser(
        description="Venice Async Port Scanner - Professional Grade Network Scanner",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    
    # Target options
    parser.add_argument("target", help="Target hostname, IP address, CIDR notation (e.g., 192.168.1.0/24), or range (e.g., 192.168.1.1-192.168.1.100)")
    
    # Port options
    parser.add_argument("-p", "--ports", default="1-1024", 
                       help="Ports to scan (e.g., '80,443,8000-8100')")
    parser.add_argument("--top-ports", type=int, metavar="N",
                       help="Scan the N most common ports")
    
    # Timing options
    parser.add_argument("-t", "--timeout", type=float, default=2.0,
                       help="Connection timeout in seconds")
    parser.add_argument("-c", "--concurrency", type=int, default=100,
                       help="Maximum concurrent connections")
    
    # Scan technique options
    parser.add_argument("-sS", "--stealth", action="store_true",
                       help="Enable stealth SYN scan (requires Scapy)")
    parser.add_argument("--nmap", action="store_true",
                       help="Use Nmap for scanning (requires python-nmap)")
    
    # Detection options
    parser.add_argument("-sV", "--version-detection", action="store_true", default=True,
                       help="Enable version detection")
    parser.add_argument("--script", nargs="?", const="default",default="default",
                       help="Run scripts (default: all available scripts)")
    parser.add_argument("--vuln", action="store_true",
                       help="Enable vulnerability detection")
    
    # Output options
    parser.add_argument("-v", "--verbose", action="store_true",
                       help="Enable verbose output")
    parser.add_argument("-oA", "--output-all", metavar="basename",
                       help="Output in all formats with the given basename")
    parser.add_argument("-oX", "--output-xml", metavar="filename",
                       help="Output in XML format")
    parser.add_argument("-oJ", "--output-json", metavar="filename",
                       help="Output in JSON format")
    parser.add_argument("-oG", "--output-grepable", metavar="filename",
                       help="Output in grepable format")
    parser.add_argument("-oN", "--output-normal", metavar="filename",
                      help="Output in normal format")
    
    # Other options
    parser.add_argument("--randomize", action="store_true",
                       help="Randomize port scanning order")
    parser.add_argument("--source-port", type=int, metavar="port",
                       help="Use specified source port")
    parser.add_argument("--interface", metavar="iface",
                       help="Use specified network interface")
    parser.add_argument("--spoof-ip", metavar="ip",
                       help="Spoof source IP address (requires root)")
    
    args = parser.parse_args()
    
    # Parse targets
    try:
        targets = parse_targets(args.target)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    
    # Parse ports
    if args.top_ports:
        # Get top N ports from nmap-services
        try:
            with open("/usr/share/nmap/nmap-services", "r") as f:
                lines = f.readlines()
            
            # Parse services file to get top ports
            port_freqs = {}
            for line in lines:
                if line.startswith("#") or not line.strip():
                    continue
                
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        port = int(parts[1].split("/")[0])
                        freq = float(parts[2])
                        port_freqs[port] = freq
                    except (ValueError, IndexError):
                        continue
            
            # Sort by frequency and get top N
            sorted_ports = sorted(port_freqs.items(), key=lambda x: x[1], reverse=True)
            ports = [port for port, _ in sorted_ports[:args.top_ports]]
        except FileNotFoundError:
            # Fall back to common ports if nmap-services is not available
            common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
            ports = common_ports[:min(args.top_ports, len(common_ports))]
    else:
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            print(f"Error: {e}")
            sys.exit(1)
    
    # Randomize ports if requested
    if args.randomize:
        random.shuffle(ports)
    
    # Determine which scripts to run
    script_scan = False
    scripts_to_run = []
    if args.script:
        script_scan = True
        if args.script == ["default"]:
            scripts_to_run = ["default"]
        else:
            scripts_to_run = args.script
    
    # Create scanner
    scanner = AsyncPortScanner(
        targets=targets,
        ports=ports,
        timeout=args.timeout,
        max_concurrency=args.concurrency,
        verbose=args.verbose,
        stealth=args.stealth,
        output_format="text",
        detect_versions=args.version_detection,
        vuln_check=args.vuln,
        script_scan=script_scan
    )
    
    # Set up output files
    output_files = {}
    if args.output_all:
        output_files["text"] = f"{args.output_all}.nmap"
        output_files["xml"] = f"{args.output_all}.xml"
        output_files["json"] = f"{args.output_all}.json"
        output_files["csv"] = f"{args.output_all}.gnmap"
    else:
        if args.output_normal:
            output_files["text"] = args.output_normal
        if args.output_xml:
            output_files["xml"] = args.output_xml
        if args.output_json:
            output_files["json"] = args.output_json
        if args.output_grepable:
            output_files["csv"] = args.output_grepable
    
    # Print scan info
    print(f"Venice Async Port Scanner")
    print(f"Starting scan on {len(targets)} targets")
    print(f"Scanning {len(ports)} ports per target")
    if args.stealth:
        print("Using stealth SYN scan technique")
    if args.version_detection:
        print("Version detection enabled")
    if args.vuln:
        print("Vulnerability detection enabled")
    if script_scan:
        print("Script scanning enabled")
    
    # Run the scan
    try:
        asyncio.run(scanner.scan_targets())
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(1)
    
    # Output results
    if not output_files:
        # Print to stdout
        scanner.print_results()
    else:
        # Save to files
        for format_type, filename in output_files.items():
            scanner.output_format = format_type
            with open(filename, "w") as f:
                # Redirect print output to file
                import sys
                original_stdout = sys.stdout
                sys.stdout = f
                
                try:
                    scanner.print_results()
                finally:
                    sys.stdout = original_stdout
            
            print(f"Results saved to {filename}")
    
    # Run Nmap if requested
    if args.nmap and NMAP_AVAILABLE:
        print("\nRunning Nmap scan for comparison...")
        for target in targets:
            nmap_result = scanner.run_nmap_scan(target, ",".join(map(str, ports)))
            if nmap_result:
                print(f"\nNmap results for {target}:")
                print(json.dumps(nmap_result, indent=2))

if __name__ == "__main__":
    main()
                                      