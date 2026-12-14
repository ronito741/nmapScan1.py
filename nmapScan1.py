#!/usr/bin/env python3
import html
import ipaddress
import json
import math
import os
import queue
import random
import re
import resource
import shlex
import socket
import ssl
import struct
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

try:
    from scapy.all import ARP, Ether, srp  # type: ignore
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

MAX_FD = 1024
try:
    s, h = resource.getrlimit(resource.RLIMIT_NOFILE)
    if s < 8192:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, h), h))
    MAX_FD, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
except Exception:
    pass


def safe_workers(requested: int, min_floor: int = 1) -> int:
    return max(min_floor, min(requested, max(min_floor, MAX_FD // 4)))


IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_EMOJIS = {
    "CRITICAL": "🚨",
    "HIGH": "🔥",
    "MEDIUM": "⚠️",
    "LOW": "ℹ️",
    "INFO": "📝",
}


def format_severity_badge(sev: str) -> str:
    clean_sev = sev.strip().upper()
    emoji = SEVERITY_EMOJIS.get(clean_sev, "🔍")
    return f"{emoji} {clean_sev}"


def classify_finding_emoji(desc: str) -> str:
    low = desc.lower()
    if "cve-" in low:
        return "💥 [CVE]"
    if any(k in low for k in ("/.env", "/.git", "unauthenticated", "backdoor", "path traversal", "kubelet", "etcd")):
        return "🔑 [EXPOSURE]"
    if any(k in low for k in ("tls", "ssl", "cipher", "certificate", "self-signed")):
        return "🔒 [TLS/CERT]"
    if any(k in low for k in ("http", "cors", "cookie", "hsts", "x-frame", "header leak", "swagger", "actuator", "admin", "robots.txt")):
        return "🌐 [WEB/API]"
    if any(k in low for k in ("firewall", "unfiltered", "stateless", "ack probe")):
        return "🧱 [FIREWALL]"
    if any(k in low for k in ("smb", "ftp", "telnet", "snmp", "postgresql", "rtsp", "openssh", "mqtt", "upnp", "adb")):
        return "🛡️ [SERVICE]"
    return "🔍 [AUDIT]"


def format_finding_label(desc: str) -> str:
    return f"{classify_finding_emoji(desc)} {desc}"


OUI_VENDORS = {
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "A4:CF:12": "Espressif (IoT)",
    "EC:FA:BC": "Espressif (IoT)",
    "78:8A:20": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:1B:63": "Apple",
    "00:1E:65": "Intel",
    "3C:F0:11": "Intel",
    "8C:8D:28": "Intel",
    "A4:C3:F0": "Intel",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "98:DA:C4": "TP-Link",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
    "00:14:22": "Dell",
    "F8:BC:12": "Dell",
    "00:26:B9": "Dell",
    "3C:D9:2B": "HP",
    "94:57:A5": "HP",
    "BC:14:EF": "Samsung",
    "50:01:BB": "Samsung",
    "F4:42:8F": "Samsung",
    "00:1A:A1": "Cisco",
    "00:26:99": "Cisco",
}


def lookup_vendor(mac: str) -> str:
    if not mac or mac == "-":
        return "-"
    return OUI_VENDORS.get(mac.upper()[:8], "Unknown")


TCP_PROBES = {
    "http": (
        b"GET / HTTP/1.1\r\nHost: {host}\r\n"
        b"User-Agent: DeepPyMap/9.2\r\nConnection: close\r\n\r\n"
    ),
    "redis": b"INFO server\r\n",
    "smtp": b"EHLO deeppymap.local\r\n",
    "docker": (
        b"GET /version HTTP/1.1\r\nHost: {host}\r\n"
        b"Connection: close\r\n\r\n"
    ),
    "rtsp": b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: DeepPyMap/9.2\r\n\r\n",
    "mqtt": b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04dpm9",
    "postgres": b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    "smb": (
        b"\x00\x00\x00\x54\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe"
        b"\x00\x00\x00\x00\x00\x31\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e"
        b"\x30\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4e\x54"
        b"\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00\x02\x53\x4d\x42\x20\x32\x2e"
        b"\x30\x30\x32\x00\x02\x53\x4d\x42\x20\x32\x2e\x3f\x3f\x3f\x00"
    ),
}

UDP_PROBES = {
    53: (
        b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07version\x04bind\x00\x00\x10\x00\x03"
    ),
    69: b"\x00\x01nonexistent\x00octet\x00",
    111: (
        b"\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00"
        b"\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02"
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00"
    ),
    123: b"\x1b" + 47 * b"\x00",
    137: (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    ),
    161: (
        b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04"
        b"\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b"
        b"\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    ),
    500: (
        b"\x00" * 16 + b"\x01\x10\x02\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x30\x00\x00\x00\x14\x00\x00\x00\x01"
        b"\x00\x00\x00\x01\x00\x00\x00\x08\x01\x01\x00\x00"
    ),
    1900: (
        b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
        b'MAN:"ssdp:discover"\r\nST:ssdp:all\r\nMX:1\r\n\r\n'
    ),
    5353: (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    ),
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
}

SIGS = [
    (r"OpenSSH[_\s]+([\d\.p]+)", "OpenSSH"),
    (r"Apache/([\d\.]+)", "Apache HTTP Server"),
    (r"nginx/([\d\.]+)", "nginx"),
    (r"Microsoft-IIS/([\d\.]+)", "Microsoft IIS"),
    (r"Cloudflare", "Cloudflare"),
    (r"vsFTPd ([\d\.]+)", "vsFTPd"),
    (r"ProFTPD ([\d\.]+)", "ProFTPD"),
    (r"Postfix", "Postfix"),
    (r"redis_version:([\d\.]+)", "Redis"),
    (r"MariaDB|([\d\.]+)-MariaDB", "MariaDB"),
    (r"MySQL\s+([\d\.]+)", "MySQL"),
    (r"PostgreSQL", "PostgreSQL"),
    (r"Dropbear sshd ([\d\.]+)", "Dropbear"),
    (r"lighttpd/([\d\.]+)", "lighttpd"),
    (r"Docker/([\d\.]+)", "Docker Engine"),
    (r"Jetty\(([\d\.]+)", "Eclipse Jetty"),
    (r"Werkzeug/([\d\.]+)", "Werkzeug"),
    (r"Express", "Node.js Express"),
]

CVE_RULES = [
    (
        r"Apache/2\.4\.(49|50)\b",
        "CRITICAL",
        "Apache 2.4.49/2.4.50 Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
        "Upgrade Apache HTTP Server immediately to 2.4.51 or later and ensure `Require all denied` is set on the root filesystem directory.",
    ),
    (
        r"vsFTPd 2\.3\.4\b",
        "CRITICAL",
        "vsFTPd 2.3.4 Backdoor Command Execution (CVE-2011-2523)",
        "Replace vsFTPd 2.3.4 with a verified distro package (`sudo apt install --reinstall vsftpd`) or migrate to SFTP over SSH.",
    ),
    (
        r"OpenSSH[_\s]+([1-6]\.|7\.[0-6]\b)",
        "MEDIUM",
        "Legacy OpenSSH < 7.7 (User Enumeration CVE-2018-15473 / outdated crypto)",
        "Upgrade OpenSSH to 9.8p1+ and set `MaxAuthTries 3`, `PermitRootLogin no`, and `PasswordAuthentication no` in `/etc/ssh/sshd_config`.",
    ),
    (
        r"OpenSSH[_\s]+(8\.[5-9]|9\.[0-7])p1",
        "HIGH",
        "Check OpenSSH regreSSHion patch status (CVE-2024-6387)",
        "Update `openssh-server` via OS security repositories to >= 9.8p1 (or vendor backport) and set `LoginGraceTime 0` if immediate patching is delayed.",
    ),
    (
        r"nginx/1\.(1[0-9]|20)\.",
        "LOW",
        "End-of-life nginx branch (< 1.22) - verify security backports",
        "Upgrade nginx to a supported mainline/stable branch (>= 1.26) and set `server_tokens off;` in `nginx.conf`.",
    ),
    (
        r"Microsoft-IIS/(6\.0|7\.[05]|8\.[05])\b",
        "HIGH",
        "End-of-life Microsoft IIS version (< 10.0)",
        "Migrate web applications to a supported Windows Server release running IIS 10.0+ with TLS 1.2/1.3 enforced.",
    ),
    (
        r"ProFTPD 1\.3\.5\b",
        "HIGH",
        "ProFTPD 1.3.5 mod_copy Unauthenticated File Copy (CVE-2015-3306)",
        "Upgrade ProFTPD to >= 1.3.6 and disable `mod_copy` unless strictly required.",
    ),
    (
        r"Werkzeug/(0\.|1\.0\.|2\.[0-2]\.)",
        "MEDIUM",
        "Outdated Python Werkzeug debugger/server release",
        "Never expose Flask/Werkzeug development servers in production; deploy behind Gunicorn/uWSGI + nginx and upgrade Werkzeug >= 3.0.3.",
    ),
]

REMEDIATION_PLAYBOOKS = [
    ("SMBv1", "Disable SMBv1 immediately: Windows PowerShell `Set-SmbServerConfiguration -EnableSMB1Protocol $false`; Linux Samba `/etc/samba/smb.conf`: `server min protocol = SMB2`."),
    ("Deprecated TLS", "Disable TLS 1.0/1.1 in server config (nginx: `ssl_protocols TLSv1.2 TLSv1.3;`; Apache: `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1`) and reload the service."),
    ("Weak TLS cipher", "Configure AEAD-only cipher suites (ECDHE + AES-GCM / ChaCha20-Poly1305) and disable RC4, 3DES, DES, and NULL ciphers."),
    ("Self-signed TLS", "Replace self-signed certificates with certificates issued by an internal PKI or Let's Encrypt ACME client."),
    ("TLS certificate expired", "Renew the X.509 certificate immediately and automate renewal via certbot or internal PKI rotation."),
    ("Unauthenticated Docker API", "Bind Docker daemon only to local UNIX socket (`unix:///var/run/docker.sock`) or require mutual TLS (`--tlsverify`) and firewall TCP 2375."),
    ("Unauthenticated Redis", "Bind Redis to `127.0.0.1`, enable `requirepass` / ACLs in `redis.conf`, and block TCP 6379 at the host firewall."),
    ("Unauthenticated MQTT", "Enable username/password authentication (`allow_anonymous false` in `mosquitto.conf`) and enforce TLS on TCP 8883."),
    ("Android Debug Bridge", "Disable network ADB (`adb usb` or `setprop service.adb.tcp.port -1`) and block TCP 5555 on untrusted networks."),
    ("Kubernetes Kubelet", "Set `--anonymous-auth=false` and `--authorization-mode=Webhook` in kubelet configuration and restrict TCP 10250 to the control plane."),
    ("Cleartext FTP", "Disable cleartext FTP (port 21) and migrate file transfers to SFTP (SSH port 22) or explicit FTPS."),
    ("Insecure Telnet", "Stop and disable the Telnet daemon (`systemctl disable --now telnet.socket`) and use key-based SSH."),
    ("Unencrypted HTTP", "Redirect all HTTP (port 80/8080) traffic to HTTPS (443) with a 301 permanent redirect."),
    ("Missing HSTS", "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all HTTPS responses."),
    ("Missing X-Frame-Options", "Add `Content-Security-Policy: frame-ancestors 'self'` and `X-Frame-Options: SAMEORIGIN` headers."),
    ("Missing X-Content-Type-Options", "Add `X-Content-Type-Options: nosniff` to prevent MIME-sniffing attacks."),
    ("Header leak", "Suppress version disclosure headers (`server_tokens off;` in nginx; `ServerTokens Prod` and `ServerSignature Off` in Apache)."),
    ("/.env", "Remove `.env` from the web root immediately, block dotfiles in web server config (`location ~ /\\. { deny all; }`), and rotate all exposed secrets/keys."),
    ("/.git/HEAD", "Remove `.git` from the deployed web directory and deny access to hidden files (`location ~ /\\. { deny all; }`)."),
    ("/swagger.json", "Restrict OpenAPI/Swagger documentation endpoints to internal networks or authenticated developer roles."),
    ("/actuator/health", "Restrict Spring Boot Actuator endpoints (`management.endpoints.web.exposure.include=health`) behind authentication or management VLAN."),
    ("unsafe HTTP methods", "Disable unused HTTP methods (`PUT`, `DELETE`, `TRACE`, `CONNECT`) in web server or reverse proxy configuration."),
    ("Permissive CORS", "Replace `Access-Control-Allow-Origin: *` with an explicit allowlist of trusted origins when `Access-Control-Allow-Credentials: true` is enabled."),
    ("Cookie missing", "Set `HttpOnly; Secure; SameSite=Lax` flags on all session and authentication cookies."),
    ("PostgreSQL", "Set `ssl = on` in `postgresql.conf` and enforce `hostssl` rules in `pg_hba.conf`."),
    ("SNMPv2c", "Disable SNMPv2c `'public'` community strings, restrict UDP 161 via ACLs, and migrate to SNMPv3 with `authPriv`."),
    ("Unfiltered", "Configure a stateful host firewall (`ufw enable` or `nftables` stateful `ct state established,related accept`) so unsolicited ACK packets are dropped."),
    ("CVE-", "Verify package version against vendor security advisories, apply vendor patches, and restrict network exposure via host firewall."),
]


def lookup_remediation(description: str, custom_rem: str = "") -> str:
    if custom_rem:
        return custom_rem
    for keyword, advice in REMEDIATION_PLAYBOOKS:
        if keyword.lower() in description.lower():
            return advice
    return "Restrict network access to trusted management IPs via firewall rules and verify service configuration against CIS benchmarks."


HTTP_AUDIT_PATHS = [
    ("/.env", "CRITICAL", "Exposed environment configuration file (/.env)"),
    ("/.git/HEAD", "HIGH", "Exposed Git repository metadata (/.git/HEAD)"),
    ("/swagger.json", "MEDIUM", "Public OpenAPI/Swagger specification (/swagger.json)"),
    ("/actuator/health", "MEDIUM", "Exposed Spring Boot Actuator endpoint (/actuator/health)"),
    ("/admin", "INFO", "Admin interface reachable (/admin)"),
    ("/robots.txt", "INFO", "robots.txt file present (/robots.txt)"),
]

WEB_PORTS = [
    80, 81, 443, 591, 2375, 2376, 3000, 3001, 4443, 5000, 5001,
    6443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443, 10250,
]
DB_PORTS = [
    21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 389, 445,
    465, 554, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 3306, 3389,
    5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017,
]
IOT_PORTS = [
    21, 22, 23, 53, 80, 81, 443, 554, 1883, 1900, 3702, 5000, 5353,
    5555, 7547, 8000, 8080, 8081, 8443, 8883, 9000, 37777, 49152,
]
CLOUD_PORTS = [
    22, 80, 443, 2375, 2376, 2379, 2380, 3000, 4243, 5000, 5432,
    6379, 6443, 8080, 8443, 9000, 9090, 9100, 9200, 10250, 10255, 27017,
]
QUICK_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 554, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
]

NVD_CACHE: dict[str, list[tuple[str, str]]] = {}
NVD_LOCK = threading.Lock()
LAST_NVD_CALL = 0.0
CUSTOM_CVE_RULES: list[tuple[str, str, str, str]] = []


def query_nvd_cves(product_version: str, api_key: str = "") -> list[tuple[str, str]]:
    global LAST_NVD_CALL
    parts = product_version.strip().rsplit(" ", 1)
    if len(parts) != 2 or not re.search(r"\d", parts[1]):
        return []
    product, version = parts[0], parts[1]
    cache_key = f"{product.lower()}:{version.lower()}"

    with NVD_LOCK:
        if cache_key in NVD_CACHE:
            return NVD_CACHE[cache_key]

        min_interval = 0.7 if api_key.strip() else 6.2
        wait = min_interval - (time.monotonic() - LAST_NVD_CALL)
        if wait > 0:
            time.sleep(wait)

        keyword = urllib.parse.quote(f"{product} {version}")
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=4"
        headers = {"User-Agent": "DeepPyMap-Audit/9.2"}
        if api_key.strip():
            headers["apiKey"] = api_key.strip()

        hits: list[tuple[str, str]] = []
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                LAST_NVD_CALL = time.monotonic()
                data = json.loads(resp.read().decode("utf-8", "ignore"))
                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    cve_id = cve.get("id", "CVE-UNKNOWN")
                    metrics = cve.get("metrics", {})
                    score = 0.0
                    sev = "MEDIUM"
                    for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if mkey in metrics and metrics[mkey]:
                            cdata = metrics[mkey][0].get("cvssData", {})
                            score = float(cdata.get("baseScore", 0.0))
                            sev = str(cdata.get("baseSeverity", sev)).upper()
                            break
                    if sev not in SEVERITY_WEIGHTS:
                        sev = "HIGH" if score >= 7.0 else ("MEDIUM" if score >= 4.0 else "LOW")
                    desc = next(
                        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                        "No English description provided.",
                    )
                    clean_desc = re.sub(r"\s+", " ", desc).strip()[:165]
                    hits.append((sev, f"{cve_id} (CVSS {score}): {clean_desc}"))
        except Exception:
            LAST_NVD_CALL = time.monotonic()

        NVD_CACHE[cache_key] = hits
        return hits


def parse_ports(raw: str) -> list[int]:
    pset = set()
    for part in raw.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = map(int, part.split("-", 1))
                pset.update(range(max(1, min(a, b)), min(65535, max(a, b)) + 1))
            except ValueError:
                pass
        elif part.isdigit() and 1 <= int(part) <= 65535:
            pset.add(int(part))
    return sorted(pset)


def parse_custom_nmap_command(cmd_str: str) -> dict:
    """Parse an Nmap-style flag string (e.g., '-sS -sV -Pn -T4 -p 22,80,443,8000-8100')."""
    cfg = {
        "scan_tech": "connect",  # connect, syn, fin, null, xmas, ack, udp
        "include_udp": False,
        "ports": list(QUICK_PORTS),
        "deep": True,
        "threads": 150,
        "timeout": 0.6,
        "jitter": 0.0,
        "shuffle": False,
        "skip_ping": False,
        "enable_nvd": False,
        "summary": [],
    }
    tokens = shlex.split(cmd_str.strip()) if cmd_str.strip() else []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "-sS":
            cfg["scan_tech"] = "syn"
            cfg["summary"].append("SYN Half-Open (-sS)")
        elif tok == "-sT":
            cfg["scan_tech"] = "connect"
            cfg["summary"].append("TCP Connect (-sT)")
        elif tok == "-sF":
            cfg["scan_tech"] = "fin"
            cfg["summary"].append("TCP FIN (-sF)")
        elif tok == "-sN":
            cfg["scan_tech"] = "null"
            cfg["summary"].append("TCP NULL (-sN)")
        elif tok == "-sX":
            cfg["scan_tech"] = "xmas"
            cfg["summary"].append("TCP Xmas (-sX)")
        elif tok == "-sA":
            cfg["scan_tech"] = "ack"
            cfg["summary"].append("TCP ACK Firewall (-sA)")
        elif tok == "-sU":
            cfg["include_udp"] = True
            cfg["summary"].append("UDP Probes (-sU)")
        elif tok in ("-sV", "-A", "-O", "-sC"):
            cfg["deep"] = True
            cfg["summary"].append(f"Service/OS Audit ({tok})")
        elif tok == "-Pn":
            cfg["skip_ping"] = True
            cfg["summary"].append("No-Ping (-Pn)")
        elif tok == "-F":
            cfg["ports"] = list(QUICK_PORTS)
            cfg["summary"].append("Fast Top Ports (-F)")
        elif tok == "-p-":
            cfg["ports"] = list(range(1, 65536))
            cfg["summary"].append("All 65,535 Ports (-p-)")
        elif tok == "-p" and i + 1 < len(tokens):
            i += 1
            parsed = parse_ports(tokens[i])
            if parsed:
                cfg["ports"] = parsed
                cfg["summary"].append(f"{len(parsed)} Port(s) (-p)")
        elif tok.startswith("-p") and len(tok) > 2:
            parsed = parse_ports(tok[2:])
            if parsed:
                cfg["ports"] = parsed
                cfg["summary"].append(f"{len(parsed)} Port(s) (-p)")
        elif tok == "--top-ports" and i + 1 < len(tokens):
            i += 1
            if tokens[i].isdigit():
                n = max(1, min(1024, int(tokens[i])))
                cfg["ports"] = list(range(1, n + 1))
                cfg["summary"].append(f"Top {n} Ports")
        elif tok == "--randomize-hosts" or tok == "-r":
            cfg["shuffle"] = tok == "--randomize-hosts"
        elif tok == "--script" and i + 1 < len(tokens):
            i += 1
            cfg["deep"] = True
            if "vuln" in tokens[i].lower():
                cfg["enable_nvd"] = True
            cfg["summary"].append(f"Script ({tokens[i]})")
        elif tok.startswith("--script="):
            val = tok.split("=", 1)[1]
            cfg["deep"] = True
            if "vuln" in val.lower():
                cfg["enable_nvd"] = True
            cfg["summary"].append(f"Script ({val})")
        elif tok == "-T0":
            cfg["threads"], cfg["timeout"], cfg["jitter"], cfg["shuffle"] = 1, 3.0, 1.5, True
            cfg["summary"].append("Paranoid (-T0)")
        elif tok == "-T1":
            cfg["threads"], cfg["timeout"], cfg["jitter"], cfg["shuffle"] = 4, 2.0, 0.7, True
            cfg["summary"].append("Sneaky (-T1)")
        elif tok == "-T2":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 15, 1.2, 0.25
            cfg["summary"].append("Polite (-T2)")
        elif tok == "-T3":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 120, 0.6, 0.0
            cfg["summary"].append("Normal (-T3)")
        elif tok == "-T4":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 300, 0.45, 0.0
            cfg["summary"].append("Aggressive (-T4)")
        elif tok == "-T5":
            cfg["threads"], cfg["timeout"], cfg["jitter"] = 500, 0.3, 0.0
            cfg["summary"].append("Insane (-T5)")
        i += 1
    return cfg


def detect_network():
    gw, local_ip, cidr, prefix_len = None, None, None, 24
    routes = []
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 8:
                    routes.append(parts)
                    if parts[1] == "00000000" and gw is None:
                        gw = socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
    except Exception:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((gw or "8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        pass

    if local_ip and routes:
        try:
            ip_obj = ipaddress.IPv4Address(local_ip)
            for parts in routes:
                dest_hex, mask_hex = parts[1], parts[7]
                if dest_hex == "00000000":
                    continue
                net_ip = socket.inet_ntoa(struct.pack("<L", int(dest_hex, 16)))
                mask_ip = socket.inet_ntoa(struct.pack("<L", int(mask_hex, 16)))
                cand = ipaddress.IPv4Network(f"{net_ip}/{mask_ip}", strict=False)
                if ip_obj in cand and 8 <= cand.prefixlen <= 30:
                    prefix_len = cand.prefixlen
                    break
        except Exception:
            pass

    if local_ip:
        try:
            cidr = str(ipaddress.ip_network(f"{local_ip}/{prefix_len}", strict=False))
        except Exception:
            pass
    return local_ip, gw, cidr


def _get_source_ip_for(target_ip: str) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((target_ip, 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _tcp_checksum(src_ip: str, dst_ip: str, tcp_header: bytes) -> int:
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp_header))
    )
    pkt = pseudo + tcp_header
    if len(pkt) % 2:
        pkt += b"\x00"
    chk = sum(struct.unpack("!%dH" % (len(pkt) // 2), pkt))
    chk = (chk >> 16) + (chk & 0xFFFF)
    chk += chk >> 16
    return ~chk & 0xFFFF


def raw_tcp_flag_probe(dst_ip: str, dst_port: int, tech: str, timeout: float = 0.6) -> str | None:
    """
    Perform raw IPv4 TCP flag probes (requires root):
    - 'syn': returns 'open' on SYN+ACK (0x12)
    - 'ack': returns 'unfiltered' on RST (0x04)
    - 'fin'/'null'/'xmas': returns 'open|filtered' when no RST is received
    """
    if not IS_ROOT or ":" in dst_ip:
        return None

    flag_map = {
        "syn": 0x02,   # SYN
        "ack": 0x10,   # ACK
        "fin": 0x01,   # FIN
        "null": 0x00,  # NULL
        "xmas": 0x29,  # FIN + PSH + URG
    }
    tcp_flags = flag_map.get(tech, 0x02)
    src_ip = _get_source_ip_for(dst_ip)
    src_port = random.randint(40000, 64000)
    seq = random.randint(100000, 0xFFFFFFFF)

    raw_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        (5 << 4),
        tcp_flags,
        65535,
        0,
        0,
    )
    csum = _tcp_checksum(src_ip, dst_ip, raw_hdr)
    tcp_pkt = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        0,
        (5 << 4),
        tcp_flags,
        65535,
        csum,
        0,
    )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as s:
            s.settimeout(timeout)
            s.sendto(tcp_pkt, (dst_ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.03, deadline - time.monotonic())
                s.settimeout(rem)
                data, addr = s.recvfrom(1024)
                if addr[0] != dst_ip or len(data) < 40:
                    continue
                ihl = (data[0] & 0x0F) * 4
                if len(data) < ihl + 14:
                    continue
                r_sport, r_dport = struct.unpack("!HH", data[ihl : ihl + 4])
                if r_sport != dst_port or r_dport != src_port:
                    continue
                r_flags = data[ihl + 13]
                if tech == "syn":
                    if (r_flags & 0x12) == 0x12:
                        # Send RST to tear down half-open state cleanly
                        rst_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq + 1, 0, (5 << 4), 0x04, 0, 0, 0)
                        rst_csum = _tcp_checksum(src_ip, dst_ip, rst_hdr)
                        rst_pkt = struct.pack("!HHIIBBHHH", src_port, dst_port, seq + 1, 0, (5 << 4), 0x04, 0, rst_csum, 0)
                        s.sendto(rst_pkt, (dst_ip, 0))
                        return "open"
                    if r_flags & 0x04:
                        return None
                elif tech == "ack":
                    if r_flags & 0x04:
                        return "unfiltered"
                elif tech in ("fin", "null", "xmas"):
                    if r_flags & 0x04:
                        return None
    except socket.timeout:
        if tech in ("fin", "null", "xmas"):
            return "open|filtered"
        return None
    except Exception:
        return None

    if tech in ("fin", "null", "xmas"):
        return "open|filtered"
    return None


def read_arp_table():
    arp = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    arp[p[0]] = p[3].upper()
    except Exception:
        pass
    return arp


def arp_broadcast_sweep(cidr: str, timeout: float = 1.8) -> dict[str, str]:
    found = {}
    if HAS_SCAPY and IS_ROOT:
        try:
            ans, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr),
                timeout=timeout,
                verbose=False,
            )
            for _, rcv in ans:
                found[rcv.psrc] = rcv.hwsrc.upper()
        except Exception:
            pass
    for ip_a, mac_a in read_arp_table().items():
        found.setdefault(ip_a, mac_a)
    return found


def ssdp_multicast_discover(timeout: float = 1.8) -> dict[str, str]:
    devices = {}
    msg = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.settimeout(timeout)
            s.sendto(msg, ("239.255.255.250", 1900))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(2048)
                    txt = data.decode("utf-8", "ignore")
                    srv = re.search(r"(?i)^SERVER:\s*(.+)$", txt, re.M)
                    devices[addr[0]] = srv.group(1).strip() if srv else "UPnP/SSDP Device"
                except socket.timeout:
                    break
    except Exception:
        pass
    return devices


def mdns_multicast_discover(timeout: float = 1.8) -> dict[str, str]:
    devices = {}
    query = (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout)
            s.sendto(query, ("224.0.0.251", 5353))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(2048)
                    strings = re.findall(rb"[a-zA-Z0-9_-]{3,32}", data)
                    label = ".".join(x.decode() for x in strings[:3]) or "mDNS Responder"
                    devices[addr[0]] = label
                except socket.timeout:
                    break
    except Exception:
        pass
    return devices


def ws_discovery_cameras(timeout: float = 1.8) -> dict[str, str]:
    devices = {}
    probe = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">'
        b'<Header><Action xmlns="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
        b'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</Action></Header>'
        b'<Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/></Body>'
        b"</Envelope>"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
            s.settimeout(timeout)
            s.sendto(probe, ("239.255.255.250", 3702))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, addr = s.recvfrom(4096)
                    txt = data.decode("utf-8", "ignore")
                    is_cam = "NetworkVideoTransmitter" in txt or "onvif" in txt.lower()
                    devices[addr[0]] = "ONVIF IP Camera" if is_cam else "WS-Discovery Host"
                except socket.timeout:
                    break
    except Exception:
        pass
    return devices


def icmp_ping(ip, timeout=0.4):
    if not IS_ROOT or ":" in ip:
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
            s.settimeout(timeout)
            pid = os.getpid() & 0xFFFF
            hdr = struct.pack("!BBHHH", 8, 0, 0, pid, 1)
            data = b"DeepPyMapPing"
            pkt = hdr + data
            chk = 0
            for i in range(0, len(pkt), 2):
                w = (pkt[i] << 8) + (pkt[i + 1] if i + 1 < len(pkt) else 0)
                chk += w
            chk = (chk >> 16) + (chk & 0xFFFF)
            chk += chk >> 16
            chk = ~chk & 0xFFFF
            pkt = struct.pack("!BBHHH", 8, 0, chk, pid, 1) + data
            s.sendto(pkt, (ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.05, deadline - time.monotonic())
                s.settimeout(rem)
                rec, addr = s.recvfrom(1024)
                if addr[0] == ip and len(rec) >= 28 and rec[20] == 0:
                    return True
    except Exception:
        return False
    return False


def fast_rdns(ip_addr: str, timeout: float = 0.3) -> str:
    result = ["-"]

    def _lookup():
        try:
            result[0] = socket.gethostbyaddr(ip_addr)[0]
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def resolve_target(target):
    infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for fam, _, _, _, sockaddr in infos:
        if fam == socket.AF_INET:
            return sockaddr[0], socket.AF_INET
    fam, _, _, _, sockaddr = infos[0]
    return sockaddr[0], fam


def guess_os(banners, ports):
    c = " ".join(banners).lower()
    if "ubuntu" in c:
        return "Linux (Ubuntu)", "High"
    if "debian" in c:
        return "Linux (Debian)", "High"
    if any(k in c for k in ("centos", "red hat", "el7", "el8", "el9", "rocky")):
        return "Linux (RHEL)", "High"
    if "microsoft-iis" in c or "windows" in c or 3389 in ports or 445 in ports:
        return "Microsoft Windows", "High"
    if "dropbear" in c:
        return "Embedded Linux (Router / IoT)", "High"
    if 22 in ports:
        return "Unix / Linux (SSH)", "Medium"
    if 80 in ports or 443 in ports:
        return "Linux / Network Appliance", "Low"
    return "Unknown (No OS signature)", "None"


def probe_tls(ip, fam, host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    is_ip = re.match(r"^[\d\.:a-fA-F]+$", host) is not None
    sni = None if is_ip else host
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((ip, port))
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                cipher = tls.cipher()
                cert = tls.getpeercert()
                cn = next(
                    (
                        v
                        for r in (cert or {}).get("subject", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                issuer_cn = next(
                    (
                        v
                        for r in (cert or {}).get("issuer", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                not_after = (cert or {}).get("notAfter", "")
                info = {
                    "tls_version": tls.version() or "unknown",
                    "cipher": cipher[0] if cipher else "unknown",
                    "cn": cn,
                    "issuer": issuer_cn,
                    "not_after": not_after,
                    "banner": "",
                }
                try:
                    tls.settimeout(timeout)
                    req = TCP_PROBES["http"].replace(
                        b"{host}", host.encode("utf-8", "ignore")
                    )
                    tls.sendall(req)
                    resp = tls.recv(4096)
                    if resp:
                        info["banner"] = resp.decode("utf-8", "ignore")
                except Exception:
                    pass
                return info
    except Exception:
        return None


def probe_mysql(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            data = s.recv(512)
            if len(data) > 6 and data[4] == 10:
                end_idx = data.find(b"\x00", 5)
                if end_idx > 5:
                    ver = data[5:end_idx].decode("utf-8", "ignore")
                    return f"MySQL {ver}"
    except Exception:
        pass
    return ""


def probe_postgres(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["postgres"])
            resp = s.recv(16)
            if resp in (b"S", b"N"):
                ssl_state = "SSL Supported" if resp == b"S" else "SSL Disabled"
                return f"PostgreSQL Server ({ssl_state})"
    except Exception:
        pass
    return ""


def probe_smb(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["smb"])
            resp = s.recv(256)
            if len(resp) >= 8:
                if resp[4:8] == b"\xffSMB":
                    return "SMB / CIFS (SMBv1 Enabled!)"
                if resp[4:8] == b"\xfeSMB":
                    return "SMB / CIFS (SMBv2/v3)"
    except Exception:
        pass
    return ""


def probe_mqtt(ip, fam, port, timeout):
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(TCP_PROBES["mqtt"])
            resp = s.recv(32)
            if len(resp) >= 4 and resp[0] == 0x20:
                rc = resp[3]
                if rc == 0:
                    return "MQTT Broker (Anonymous Access Allowed)"
                return f"MQTT Broker (CONNACK rc={rc})"
    except Exception:
        pass
    return ""


def audit_http_advanced(ip, fam, host, port, use_tls, timeout):
    hits = []
    ctx = None
    sni = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        is_ip = re.match(r"^[\d\.:a-fA-F]+$", host) is not None
        sni = None if is_ip else host

    def _send_http(raw_req: bytes) -> str:
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(min(0.65, timeout))
            raw.connect((ip, port))
            if use_tls and ctx:
                with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                    tls.settimeout(min(0.65, timeout))
                    tls.sendall(raw_req)
                    return tls.recv(2048).decode("utf-8", "ignore")
            raw.sendall(raw_req)
            return raw.recv(2048).decode("utf-8", "ignore")

    for path, sev, desc in HTTP_AUDIT_PATHS:
        try:
            req = (
                f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: DeepPyMap/9.2\r\nConnection: close\r\n\r\n"
            ).encode("utf-8", "ignore")
            resp = _send_http(req)
            first_line = resp.splitlines()[0] if resp else ""
            if re.search(r"HTTP/1\.[01]\s+200\b", first_line):
                hits.append((sev, f"{desc} [HTTP 200]"))
        except Exception:
            continue

    try:
        opt_req = (
            f"OPTIONS / HTTP/1.1\r\nHost: {host}\r\n"
            f"Origin: https://audit.example.local\r\n"
            f"User-Agent: DeepPyMap/9.2\r\nConnection: close\r\n\r\n"
        ).encode("utf-8", "ignore")
        opt_resp = _send_http(opt_req)
        allow_m = re.search(r"(?im)^Allow:\s*(.+)$", opt_resp)
        if allow_m:
            methods = {m.strip().upper() for m in allow_m.group(1).split(",")}
            risky = methods & {"PUT", "DELETE", "TRACE", "CONNECT"}
            if risky:
                hits.append(("MEDIUM", f"Potentially unsafe HTTP methods enabled: {', '.join(sorted(risky))}"))
        if re.search(r"(?im)^Access-Control-Allow-Origin:\s*\*", opt_resp) and re.search(
            r"(?im)^Access-Control-Allow-Credentials:\s*true", opt_resp
        ):
            hits.append(("HIGH", "Permissive CORS wildcard (*) combined with Allow-Credentials: true"))
    except Exception:
        pass

    return hits


def fingerprint(
    ip,
    fam,
    host,
    port,
    timeout,
    deep=True,
    enable_nvd=False,
    nvd_api_key="",
    port_state="open",
    scan_tech="connect",
):
    res = {
        "port": port,
        "proto": "tcp",
        "state": port_state,
        "service": "unknown",
        "product": "",
        "banner": "",
        "full_banner": "",
        "title": "",
        "tls": None,
        "findings": [],
        "custom_remediations": {},
    }
    try:
        res["service"] = socket.getservbyport(port, "tcp")
    except OSError:
        pass

    if port_state == "unfiltered":
        res["product"] = "Stateless Firewall / Unfiltered (ACK -> RST)"
        res["banner"] = "TCP ACK probe elicited RST packet (port is not filtered by stateful firewall)"
        res["full_banner"] = res["banner"]
        res["findings"].append(("INFO", f"Unfiltered port {port}/tcp detected via TCP ACK probe (stateless firewall rule)"))
        return res

    if port_state == "open|filtered":
        res["product"] = f"No RST on {scan_tech.upper()} probe"
        res["banner"] = f"TCP {scan_tech.upper()} scan received no RST response (open or packet-filtered)"
        res["full_banner"] = res["banner"]
        return res

    if not deep:
        return res

    if port == 3306:
        my_ver = probe_mysql(ip, fam, port, timeout)
        if my_ver:
            res["service"] = "mysql"
            res["product"] = my_ver
            res["banner"] = my_ver
            res["full_banner"] = my_ver
            if enable_nvd:
                res["findings"].extend(query_nvd_cves(my_ver, nvd_api_key))
            return res
    elif port == 5432:
        pg_ver = probe_postgres(ip, fam, port, timeout)
        if pg_ver:
            res["service"] = "postgresql"
            res["product"] = pg_ver
            res["banner"] = pg_ver
            res["full_banner"] = pg_ver
            if "SSL Disabled" in pg_ver:
                res["findings"].append(("MEDIUM", "PostgreSQL server does not enforce TLS/SSL"))
            return res
    elif port == 445:
        smb_ver = probe_smb(ip, fam, port, timeout)
        if smb_ver:
            res["service"] = "microsoft-ds"
            res["product"] = smb_ver
            res["banner"] = smb_ver
            res["full_banner"] = smb_ver
            if "SMBv1" in smb_ver:
                res["findings"].append(("HIGH", "Legacy SMBv1 protocol negotiated (vulnerable to EternalBlue/MS17-010)"))
            else:
                res["findings"].append(("INFO", "SMBv2/v3 active (verify share permissions and SMB signing)"))
            return res
    elif port == 1883:
        mqtt_ver = probe_mqtt(ip, fam, port, timeout)
        if mqtt_ver:
            res["service"] = "mqtt"
            res["product"] = mqtt_ver
            res["banner"] = mqtt_ver
            res["full_banner"] = mqtt_ver
            if "Anonymous" in mqtt_ver:
                res["findings"].append(("HIGH", "Unauthenticated MQTT broker allows anonymous topic pub/sub"))
            return res

    raw, tls = "", probe_tls(ip, fam, host, port, timeout)
    if tls:
        res["tls"] = {
            "tls_version": tls["tls_version"],
            "cipher": tls["cipher"],
            "cn": tls["cn"],
            "issuer": tls.get("issuer", ""),
            "not_after": tls.get("not_after", ""),
        }
        if tls["banner"]:
            raw = tls["banner"]
            if res["service"] == "unknown":
                res["service"] = "https"
        if tls["tls_version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            res["findings"].append(("HIGH", f"Deprecated TLS supported: {tls['tls_version']}"))
        c_up = tls["cipher"].upper()
        if any(w in c_up for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")):
            res["findings"].append(("HIGH", f"Weak TLS cipher negotiated: {tls['cipher']}"))
        if tls.get("cn") and tls.get("issuer") and tls["cn"] == tls["issuer"]:
            res["findings"].append(("LOW", "Self-signed TLS certificate detected"))
        if tls.get("not_after"):
            try:
                exp_dt = datetime.strptime(tls["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_dt - datetime.now(timezone.utc)).days
                if days_left < 0:
                    res["findings"].append(("MEDIUM", f"TLS certificate expired ({tls['not_after']})"))
                elif days_left <= 30:
                    res["findings"].append(("LOW", f"TLS certificate expiring soon ({days_left} days left)"))
            except Exception:
                pass

    if not raw:
        if port == 2375:
            order = ["docker", "http"]
        elif port == 554:
            order = ["rtsp", "passive"]
        elif port in WEB_PORTS or res["service"] in ("http", "http-alt"):
            order = ["http"]
        elif port == 6379:
            order = ["redis"]
        elif port in (25, 587):
            order = ["smtp"]
        else:
            order = ["passive", "http"]

        for mode in order:
            try:
                with socket.socket(fam, socket.SOCK_STREAM) as s:
                    if mode == "passive":
                        s.settimeout(min(0.45, timeout))
                        s.connect((ip, port))
                        d = s.recv(2048)
                    else:
                        s.settimeout(timeout)
                        s.connect((ip, port))
                        pay = (
                            TCP_PROBES[mode].replace(b"{host}", host.encode("utf-8", "ignore"))
                            if mode in ("http", "docker")
                            else TCP_PROBES[mode]
                        )
                        s.sendall(pay)
                        d = s.recv(4096)
                    if d:
                        raw = d.decode("utf-8", "ignore")
                        break
            except Exception:
                continue

    clean = re.sub(r"[^\x20-\x7e\r\n]", "", raw)
    lines = [l.strip() for l in clean.splitlines() if l.strip()]
    title_m = re.search(r"<title[^>]*>(.*?)</title>", clean, re.I | re.S)
    if title_m:
        res["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:60]

    res["banner"] = " | ".join(lines[:3])[:140]
    res["full_banner"] = clean[:2500]

    for pat, name in SIGS:
        m = re.search(pat, clean, re.I)
        if m:
            ver = next((g for g in m.groups() if g), "") if m.lastindex else ""
            res["product"] = f"{name} {ver}".strip()
            break

    for cve_pat, cve_sev, cve_msg, cve_rem in CVE_RULES + CUSTOM_CVE_RULES:
        if re.search(cve_pat, clean, re.I):
            res["findings"].append((cve_sev, cve_msg))
            if cve_rem:
                res["custom_remediations"][cve_msg] = cve_rem

    if enable_nvd and res["product"]:
        res["findings"].extend(query_nvd_cves(res["product"], nvd_api_key))

    if port == 2375 and "ApiVersion" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Docker API exposed"))
    if port == 6379 and "redis_version" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Redis exposed"))
    if port == 5555:
        res["findings"].append(("HIGH", "Android Debug Bridge (ADB) TCP port 5555 exposed"))
    if port == 10250 and "HTTP/" in clean:
        res["findings"].append(("HIGH", "Kubernetes Kubelet API endpoint reachable on port 10250"))
    if port == 21 and "220" in clean:
        res["findings"].append(("MEDIUM", "Cleartext FTP service active"))
    if port == 23:
        res["findings"].append(("HIGH", "Insecure Telnet service active"))
    if port == 554 and "RTSP/" in clean:
        res["service"] = "rtsp"
        res["findings"].append(("INFO", "RTSP media stream endpoint active (verify authentication)"))
    if port in (80, 8080) and not tls and "HTTP/" in clean:
        res["findings"].append(("LOW", "Unencrypted HTTP service active"))

    low_raw = clean.lower()
    if "http/" in low_raw:
        for l in lines:
            if l.lower().startswith(("server:", "x-powered-by:")):
                res["findings"].append(("INFO", f"Header leak -> {l}"))
            if l.lower().startswith("set-cookie:"):
                c_low = l.lower()
                c_name = l.split(":", 1)[1].strip().split(";", 1)[0]
                if "httponly" not in c_low:
                    res["findings"].append(("LOW", f"Cookie missing HttpOnly flag ({c_name})"))
                if tls and "secure" not in c_low:
                    res["findings"].append(("LOW", f"Cookie missing Secure flag over HTTPS ({c_name})"))
        if tls and "strict-transport-security:" not in low_raw:
            res["findings"].append(("LOW", "Missing HSTS security header"))
        if "x-frame-options:" not in low_raw and "frame-ancestors" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Frame-Options / CSP frame-ancestors"))
        if "x-content-type-options:" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Content-Type-Options: nosniff"))

        adv_hits = audit_http_advanced(ip, fam, host, port, bool(tls), timeout)
        res["findings"].extend(adv_hits)

    return res


def scan_port(
    ip,
    fam,
    host,
    port,
    timeout,
    jitter,
    deep,
    stop_event,
    enable_nvd=False,
    nvd_api_key="",
    scan_tech="connect",
):
    if stop_event.is_set():
        return None
    if jitter > 0:
        if stop_event.wait(random.uniform(0, jitter)):
            return None

    port_state = None
    if scan_tech in ("syn", "fin", "null", "xmas", "ack") and IS_ROOT and fam == socket.AF_INET:
        port_state = raw_tcp_flag_probe(ip, port, scan_tech, timeout)
        if not port_state:
            return None
    else:
        try:
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, port)) != 0:
                    return None
                port_state = "open"
        except OSError:
            return None

    if stop_event.is_set():
        return None
    return fingerprint(
        ip,
        fam,
        host,
        port,
        max(0.45, timeout * 1.2),
        deep,
        enable_nvd,
        nvd_api_key,
        port_state=port_state,
        scan_tech=scan_tech,
    )


def _probe_single_udp(ip, fam, port, pay, timeout, stop_event):
    if stop_event.is_set():
        return None
    try:
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pay, (ip, port))
            data, _ = s.recvfrom(2048)
            if data:
                try:
                    svc = socket.getservbyport(port, "udp")
                except OSError:
                    svc = "udp-service"
                raw_txt = data.decode("utf-8", "ignore").strip()
                clean = re.sub(r"[^\x20-\x7e]", ".", raw_txt)[:65]
                fnd = (
                    [("HIGH", "SNMPv2c 'public' community string enabled")]
                    if port == 161
                    else []
                )
                return {
                    "port": port,
                    "proto": "udp",
                    "state": "open",
                    "service": svc,
                    "product": "UDP Active",
                    "banner": clean or f"{len(data)} bytes received",
                    "full_banner": re.sub(r"[^\x20-\x7e\r\n]", ".", raw_txt)[:2500],
                    "title": "",
                    "tls": None,
                    "findings": fnd,
                    "custom_remediations": {},
                }
    except Exception:
        return None
    return None


def compute_risk_score(ports_list: list[dict]) -> int:
    total = 0
    for p in ports_list:
        for sev, _ in p.get("findings", []):
            total += SEVERITY_WEIGHTS.get(sev, 0)
    return total


def _render_report_section(rep: dict) -> str:
    rows = ""
    for p in rep["ports"]:
        tls = (
            f"<br><small style='color:#38bdf8'>🔒 TLS: {html.escape(p['tls']['tls_version'])} "
            f"({html.escape(p['tls']['cipher'])})</small>"
            if p.get("tls")
            else ""
        )
        title_h = (
            f"<br><small style='color:#f8fafc'>🌐 Title: {html.escape(p['title'])}</small>"
            if p.get("title")
            else ""
        )
        fnd = "".join(
            f"<div style='margin-top:4px'><span style='background:{'#dc2626' if s in ('CRITICAL','HIGH') else '#2563eb'};"
            f"color:#fff;padding:1px 6px;border-radius:4px;font-size:11px'>{html.escape(format_severity_badge(s))}</span> "
            f"{html.escape(format_finding_label(m))}</div>"
            for s, m in p.get("findings", [])
        )
        st_lbl = html.escape(p.get("state", "open").upper())
        rows += (
            f"<tr><td><b>{p['port']}/{html.escape(p['proto'])}</b></td>"
            f"<td style='color:#4ade80'><b>🟢 {st_lbl}</b></td><td>{html.escape(p['service'])}</td>"
            f"<td>{html.escape(p['product'] or '-')}</td>"
            f"<td><code>{html.escape(p['banner'][:120])}</code>{title_h}{tls}{fnd}</td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='5' style='color:#94a3b8'>No open ports discovered on this target.</td></tr>"
    return (
        f"<div class='host-card'>"
        f"<h2 style='color:#38bdf8;margin-bottom:4px'>🖥️ {html.escape(rep['target'])} ({html.escape(rep['ip'])}) "
        f"<span style='color:#facc15;font-size:15px'>[⚡ Risk Score: {rep.get('risk_score', 0)}]</span></h2>"
        f"<p style='color:#94a3b8;margin-top:0'>OS: {html.escape(rep['os_guess'])} | Technique: {html.escape(rep.get('technique', 'connect').upper())} | "
        f"Ports: {len(rep['ports'])} | Duration: {rep['duration_seconds']}s | {html.escape(rep['timestamp'])}</p>"
        f"<table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product</th><th>Details & Findings</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )


def export_html(fname: str, reports: list[dict], title: str = "DeepPyMap Scan Report"):
    sections = "\n".join(_render_report_section(r) for r in reports)
    total_ports = sum(len(r["ports"]) for r in reports)
    total_findings = sum(len(p.get("findings", [])) for r in reports for p in r["ports"])
    report_html = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:40px}}"
        f".host-card{{background:#1e293b;padding:20px;border-radius:10px;margin-bottom:28px;border:1px solid #334155}}"
        f"table{{width:100%;border-collapse:collapse;background:#0f172a;margin-top:12px}}"
        f"th,td{{padding:10px 12px;text-align:left;border-bottom:1px solid #334155;vertical-align:top}}"
        f"th{{background:#0284c7;color:#fff}}</style></head><body>"
        f"<h1 style='color:#38bdf8'>🛡️ {html.escape(title)}</h1>"
        f"<p>Hosts Scanned: <b>{len(reports)}</b> | Total Ports Found: <b>{total_ports}</b> | "
        f"Total Findings: <b>{total_findings}</b></p>"
        f"{sections}</body></html>"
    )
    with open(fname, "w", encoding="utf-8") as f:
        f.write(report_html)


class DeepPyMapGUI:
    MODES = [
        ("1", "1 - Quick Triage (Top 21 TCP Connect Ports)"),
        ("2", "2 - Standard Vulnerability Audit (1-1024 + CVE/CORS/Paths)"),
        ("3", "3 - Full TCP Vulnerability Scan (All 65,535 Ports)"),
        ("A", "A - Scan Everything (65,535 TCP + UDP + Deep Audit)"),
        ("4", "4 - Web & API Security Audit (23 Ports + CORS/Cookies/Paths)"),
        ("5", "5 - Database & Infra Audit (MySQL/PG/SMB/MQTT/RTSP)"),
        ("6", "6 - Extended UDP Service Probe (10 Protocols)"),
        ("7", "7 - Low & Slow Stealth (Jitter + Randomized Order)"),
        ("S", "S - TCP SYN Half-Open Stealth (-sS, Root Raw Socket)"),
        ("F", "F - TCP FIN / NULL / Xmas Firewall Probe (-sF/-sN/-sX)"),
        ("K", "K - TCP ACK Stateful Firewall Mapper (-sA)"),
        ("I", "I - IoT / Smart Home & Embedded Device Audit (23 Ports)"),
        ("C", "C - Cloud / Docker / Kubernetes Container Audit (22 Ports)"),
        ("9", "9 - Custom Port Range (-p)"),
        ("10", "10 - Custom Nmap-Style Command (Flags + Ports)"),
    ]

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("DeepPyMap v9.2  •  Multi-Technique Scanner, Nmap-Flag Engine & Remediation Suite")
        self.root.geometry("1480x935")
        self.root.minsize(1140, 740)

        self.bg = "#0b1120"
        self.panel = "#162032"
        self.row_alt = "#1c283e"
        self.card = "#24324a"
        self.fg = "#f1f5f9"
        self.muted = "#94a3b8"
        self.accent = "#38bdf8"
        self.green = "#4ade80"
        self.yellow = "#facc15"
        self.red = "#f87171"

        self.font_size = 11
        self.root.configure(bg=self.bg)
        self.ui_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scanning = False

        self.sessions = {}
        self.discovered_lan = []
        self.active_session_key = None
        self.live_items = []
        self.live_findings_count = 0
        self.diff_rows_cache = []
        self.sort_state = {}

        self.local_ip, self.gw, self.auto_cidr = detect_network()

        self._setup_styles()
        self._build_ui()
        self._render_inspector_welcome()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(80, self._poll_queue)

    def _on_close(self):
        self.stop_event.set()
        self.root.destroy()

    def _adjust_font(self, delta: int):
        self.font_size = max(9, min(16, self.font_size + delta))
        self._setup_styles()
        self.inspector_text.config(font=("Consolas", self.font_size))

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        row_h = max(28, int(self.font_size * 2.8))
        style.configure("TFrame", background=self.bg)
        style.configure("Panel.TFrame", background=self.panel)
        style.configure("TLabel", background=self.panel, foreground=self.fg, font=("Segoe UI", self.font_size))
        style.configure("Header.TLabel", background=self.bg, foreground=self.accent, font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background=self.bg, foreground=self.muted, font=("Segoe UI", 10))

        style.configure(
            "Treeview",
            background=self.panel,
            foreground=self.fg,
            fieldbackground=self.panel,
            rowheight=row_h,
            borderwidth=0,
            font=("Consolas", self.font_size),
        )
        style.configure(
            "Treeview.Heading",
            background="#0284c7",
            foreground="#ffffff",
            font=("Segoe UI", self.font_size, "bold"),
            relief="flat",
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#0369a1")], foreground=[("selected", "#ffffff")])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=self.card,
            background=self.accent,
            bordercolor=self.card,
            lightcolor=self.accent,
            darkcolor=self.accent,
        )

    def _build_ui(self):
        top_bar = ttk.Frame(self.root)
        top_bar.pack(fill="x", padx=18, pady=(12, 6))

        ttk.Label(top_bar, text="🛡️ DeepPyMap v9.2", style="Header.TLabel").pack(side="left")

        zoom_frame = ttk.Frame(top_bar)
        zoom_frame.pack(side="right", padx=(12, 0))
        tk.Button(
            zoom_frame,
            text="A-",
            command=lambda: self._adjust_font(-1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)
        tk.Button(
            zoom_frame,
            text="A+",
            command=lambda: self._adjust_font(1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)

        priv_txt = "🔑 ROOT (SYN/FIN/ACK + ARP + ICMP)" if IS_ROOT else "👤 USER (TCP Connect + Multicast)"
        net_info = (
            f"Host: {self.local_ip or '?'}   |   Gateway: {self.gw or '?'}   |   "
            f"Subnet: {self.auto_cidr or '?'}   |   {priv_txt}"
        )
        ttk.Label(top_bar, text=net_info, style="Sub.TLabel").pack(side="right", pady=4)

        # Control Panel
        ctrl = ttk.Frame(self.root, style="Panel.TFrame", padding=12)
        ctrl.pack(fill="x", padx=18, pady=6)

        ttk.Label(ctrl, text="Target(s) (IP / List / CIDR):").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        self.target_var = tk.StringVar(value="")
        self.target_entry = tk.Entry(
            ctrl,
            textvariable=self.target_var,
            width=28,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.target_entry.grid(row=0, column=1, sticky="we", padx=(0, 6), pady=4, ipady=5)
        self.target_entry.bind("<Return>", lambda _e: self.start_scan())

        tk.Button(
            ctrl,
            text="Fill Gateway",
            command=self._fill_gateway,
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).grid(row=0, column=2, padx=(0, 14), pady=4)

        ttk.Label(ctrl, text="Scan Profile:").grid(row=0, column=3, sticky="w", padx=(0, 8), pady=4)
        self.mode_var = tk.StringVar(value=self.MODES[1][1])
        self.mode_combo = ttk.Combobox(
            ctrl,
            textvariable=self.mode_var,
            values=[m[1] for m in self.MODES],
            state="readonly",
            width=48,
            font=("Segoe UI", 10),
        )
        self.mode_combo.grid(row=0, column=4, columnspan=3, sticky="we", padx=(0, 10), pady=4, ipady=2)
        self.mode_combo.bind("<<ComboboxSelected>>", self._on_mode_change)

        ttk.Label(ctrl, text="Custom Ports (Mode 9):").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        self.ports_var = tk.StringVar(value="")
        self.ports_entry = tk.Entry(
            ctrl,
            textvariable=self.ports_var,
            width=28,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.ports_entry.grid(row=1, column=1, columnspan=2, sticky="we", padx=(0, 14), pady=4, ipady=5)

        ttk.Label(ctrl, text="Threads:").grid(row=1, column=3, sticky="w", padx=(0, 8), pady=4)
        self.threads_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.threads_var,
            width=7,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=4, sticky="w", padx=(0, 10), pady=4, ipady=5)

        ttk.Label(ctrl, text="Timeout (s):").grid(row=1, column=5, sticky="w", padx=(0, 8), pady=4)
        self.timeout_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.timeout_var,
            width=7,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=6, sticky="w", padx=(0, 10), pady=4, ipady=5)

        # Row 2: Custom Nmap-Style Flag Engine (Mode 10)
        ttk.Label(ctrl, text="Nmap Flags (Mode 10):").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=4)
        self.nmap_flags_var = tk.StringVar(value="")
        self.nmap_flags_entry = tk.Entry(
            ctrl,
            textvariable=self.nmap_flags_var,
            bg=self.card,
            fg="#e0f2fe",
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        )
        self.nmap_flags_entry.grid(row=2, column=1, columnspan=4, sticky="we", padx=(0, 8), pady=4, ipady=5)
        self.nmap_flags_entry.bind("<Return>", lambda _e: self._run_custom_nmap_profile())

        preset_bar = ttk.Frame(ctrl, style="Panel.TFrame")
        preset_bar.grid(row=2, column=5, columnspan=2, sticky="w", pady=4)
        for lbl, flag_preset in [
            ("SYN+Ver", "-sS -sV -T4 -p 21,22,25,53,80,139,443,445,3306,3389,8080"),
            ("Stealth FIN", "-sF -T2 -p 22,80,443,445,3389"),
            ("FW ACK", "-sA -T3 -p 22,80,443,445,3389,8080"),
            ("Full Vuln", "-sT -sV -sU --script vuln -T4 -p 1-1024"),
        ]:
            tk.Button(
                preset_bar,
                text=lbl,
                command=lambda fp=flag_preset: self._apply_nmap_preset(fp),
                bg=self.card,
                fg=self.accent,
                activebackground="#334155",
                activeforeground="#ffffff",
                relief="flat",
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=3,
                cursor="hand2",
            ).pack(side="left", padx=2)

        # Row 3: Threat Intel & Signature Sources
        self.nvd_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            ctrl,
            text="🌐 Live NIST NVD CVE Lookup",
            variable=self.nvd_var,
            bg=self.panel,
            fg=self.yellow,
            selectcolor=self.card,
            activebackground=self.panel,
            activeforeground=self.yellow,
            font=("Segoe UI", 10, "bold"),
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(4, 0))

        ttk.Label(ctrl, text="NVD API Key (opt):").grid(row=3, column=2, sticky="e", padx=(0, 6), pady=(4, 0))
        self.nvd_key_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.nvd_key_var,
            show="*",
            width=18,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        ).grid(row=3, column=3, sticky="we", padx=(0, 10), pady=(4, 0), ipady=4)

        tk.Button(
            ctrl,
            text="📂 Load Offline CVE JSON",
            command=self._load_custom_cve_json,
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).grid(row=3, column=4, columnspan=2, sticky="w", pady=(4, 0))

        self.custom_rules_lbl = tk.Label(
            ctrl,
            text=f"Signatures: {len(CVE_RULES)} built-in",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        )
        self.custom_rules_lbl.grid(row=3, column=6, sticky="w", pady=(4, 0))

        btn_frame = ttk.Frame(ctrl, style="Panel.TFrame")
        btn_frame.grid(row=0, column=7, rowspan=4, sticky="e", padx=(10, 0))

        self.start_btn = tk.Button(
            btn_frame,
            text="▶ Start Scan",
            command=self.start_scan,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.start_btn.pack(side="top", fill="x", pady=(0, 6))

        sub_btns = ttk.Frame(btn_frame, style="Panel.TFrame")
        sub_btns.pack(side="top", fill="x")

        self.sweep_btn = tk.Button(
            sub_btns,
            text="📡 Omni Subnet Sweep",
            command=self.start_subnet_sweep,
            bg=self.card,
            fg=self.green,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.sweep_btn.pack(side="left", padx=(0, 5))

        self.stop_btn = tk.Button(
            sub_btns,
            text="■ Stop",
            command=self.stop_scan,
            state="disabled",
            bg=self.card,
            fg=self.red,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.stop_btn.pack(side="left")

        ctrl.columnconfigure(1, weight=1)
        ctrl.columnconfigure(4, weight=1)

        # Summary & Filter Bar
        stats = ttk.Frame(self.root)
        stats.pack(fill="x", padx=18, pady=(4, 6))

        self.os_lbl = tk.Label(stats, text="🖥️ OS: —", bg=self.card, fg=self.accent, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.os_lbl.pack(side="left", padx=(0, 6))

        self.risk_lbl = tk.Label(stats, text="⚡ Risk: 0", bg=self.card, fg=self.red, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.risk_lbl.pack(side="left", padx=(0, 6))

        self.open_lbl = tk.Label(stats, text="🟢 Open: 0", bg=self.card, fg=self.green, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.open_lbl.pack(side="left", padx=(0, 6))

        self.find_lbl = tk.Label(stats, text="⚠️ Host Findings: 0", bg=self.card, fg=self.yellow, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.find_lbl.pack(side="left", padx=(0, 6))

        self.global_find_lbl = tk.Label(stats, text="🚨 All Findings: 0", bg=self.card, fg=self.red, font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        self.global_find_lbl.pack(side="left", padx=(0, 6))

        self.time_lbl = tk.Label(stats, text="⏱️ 0.00s", bg=self.card, fg=self.fg, font=("Segoe UI", 10), padx=10, pady=6)
        self.time_lbl.pack(side="left", padx=(0, 10))

        tk.Label(stats, text="🔍 Filter:", bg=self.bg, fg=self.muted, font=("Segoe UI", 10)).pack(side="left", padx=(0, 4))
        self.filter_var = tk.StringVar(value="")
        self.filter_var.trace_add("write", lambda *_args: self._apply_filter())
        tk.Entry(
            stats,
            textvariable=self.filter_var,
            width=15,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        ).pack(side="left", ipady=5)

        tk.Button(
            stats,
            text="Clear All",
            command=self.clear_results,
            bg=self.card,
            fg=self.muted,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        ).pack(side="right", padx=(5, 0))

        self.export_all_btn = tk.Button(
            stats,
            text="Export All (HTML)",
            command=self.export_all_html,
            state="disabled",
            bg=self.card,
            fg=self.green,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_all_btn.pack(side="right", padx=(5, 0))

        self.export_html_btn = tk.Button(
            stats,
            text="Export HTML",
            command=lambda: self.export_report("html"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_html_btn.pack(side="right", padx=(5, 0))

        self.export_json_btn = tk.Button(
            stats,
            text="Export JSON",
            command=lambda: self.export_report("json"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.export_json_btn.pack(side="right", padx=(5, 0))

        self.diff_btn = tk.Button(
            stats,
            text="Compare Baseline",
            command=self.compare_baseline,
            state="disabled",
            bg=self.card,
            fg=self.yellow,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=9,
            pady=5,
            cursor="hand2",
        )
        self.diff_btn.pack(side="right")

        # Main Split Workspace
        workspace = ttk.Frame(self.root)
        workspace.pack(fill="both", expand=True, padx=18, pady=4)

        sidebar = ttk.Frame(workspace, style="Panel.TFrame", width=255)
        sidebar.pack(side="left", fill="y", padx=(0, 12))
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="SCANNED HOSTS (BY RISK)",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            padx=12,
            pady=9,
        ).pack(fill="x")

        self.session_tree = ttk.Treeview(sidebar, columns=("host", "open", "risk"), show="headings")
        self.session_tree.heading("host", text="TARGET")
        self.session_tree.heading("open", text="OPEN")
        self.session_tree.heading("risk", text="RISK")
        self.session_tree.column("host", width=145, anchor="w")
        self.session_tree.column("open", width=52, anchor="center", stretch=False)
        self.session_tree.column("risk", width=55, anchor="center", stretch=False)
        self.session_tree.pack(fill="both", expand=True)
        self.session_tree.bind("<<TreeviewSelect>>", self._on_session_select)

        right_pane = tk.PanedWindow(
            workspace,
            orient="vertical",
            bg=self.bg,
            sashwidth=6,
            sashrelief="flat",
            bd=0,
        )
        right_pane.pack(side="left", fill="both", expand=True)

        nb_style = ttk.Style()
        nb_style.configure("TNotebook", background=self.bg, borderwidth=0)
        nb_style.configure("TNotebook.Tab", background=self.card, foreground=self.fg, padding=(12, 7), font=("Segoe UI", 10, "bold"))
        nb_style.map("TNotebook.Tab", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

        self.notebook = ttk.Notebook(right_pane)
        right_pane.add(self.notebook, minsize=280, stretch="always")
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # Tab 1: Discovered Ports & Services
        ports_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(ports_tab, text="🟢 Open Ports & Services")

        cols = ("port", "state", "service", "product", "tls_title", "banner")
        self.tree = ttk.Treeview(ports_tab, columns=cols, show="headings")
        self.tree.heading("port", text="PORT / PROTO", command=lambda: self._sort_treeview(self.tree, "port", numeric=True))
        self.tree.heading("state", text="STATE", command=lambda: self._sort_treeview(self.tree, "state"))
        self.tree.heading("service", text="SERVICE", command=lambda: self._sort_treeview(self.tree, "service"))
        self.tree.heading("product", text="PRODUCT / VERSION", command=lambda: self._sort_treeview(self.tree, "product"))
        self.tree.heading("tls_title", text="TLS / WEB TITLE", command=lambda: self._sort_treeview(self.tree, "tls_title"))
        self.tree.heading("banner", text="BANNER SUMMARY", command=lambda: self._sort_treeview(self.tree, "banner"))

        self.tree.column("port", width=120, anchor="center", stretch=False)
        self.tree.column("state", width=135, anchor="center", stretch=False)
        self.tree.column("service", width=125, anchor="w", stretch=False)
        self.tree.column("product", width=190, anchor="w", stretch=False)
        self.tree.column("tls_title", width=240, anchor="w")
        self.tree.column("banner", width=390, anchor="w")

        self.tree.tag_configure("odd", background=self.row_alt)
        self.tree.tag_configure("even", background=self.panel)
        self.tree.tag_configure("alert", background="#3b1822", foreground="#fecaca")
        self.tree.tag_configure("udp", foreground="#e879f9")
        self.tree.tag_configure("fw", foreground="#38bdf8")

        vsb = ttk.Scrollbar(ports_tab, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(ports_tab, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_port_select)
        self.tree.bind("<Button-3>", self._show_port_context_menu)

        # Tab 2: Host Security Findings
        find_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(find_tab, text="⚠️ Host Findings")

        f_cols = ("severity", "port", "description")
        self.find_tree = ttk.Treeview(find_tab, columns=f_cols, show="headings")
        self.find_tree.heading("severity", text="SEVERITY", command=lambda: self._sort_treeview(self.find_tree, "severity"))
        self.find_tree.heading("port", text="PORT", command=lambda: self._sort_treeview(self.find_tree, "port", numeric=True))
        self.find_tree.heading("description", text="CATEGORY & VULNERABILITY DETAILS (CLICK FOR REMEDIATION)", command=lambda: self._sort_treeview(self.find_tree, "description"))

        self.find_tree.column("severity", width=140, anchor="center", stretch=False)
        self.find_tree.column("port", width=110, anchor="center", stretch=False)
        self.find_tree.column("description", width=800, anchor="w")

        self.find_tree.tag_configure("CRITICAL", background="#451a24", foreground="#fca5a5")
        self.find_tree.tag_configure("HIGH", foreground="#fb923c")
        self.find_tree.tag_configure("MEDIUM", foreground="#facc15")
        self.find_tree.tag_configure("LOW", foreground="#38bdf8")
        self.find_tree.tag_configure("INFO", foreground="#cbd5e1")

        f_vsb = ttk.Scrollbar(find_tab, orient="vertical", command=self.find_tree.yview)
        f_hsb = ttk.Scrollbar(find_tab, orient="horizontal", command=self.find_tree.xview)
        self.find_tree.configure(yscrollcommand=f_vsb.set, xscrollcommand=f_hsb.set)
        f_vsb.pack(side="right", fill="y")
        f_hsb.pack(side="bottom", fill="x")
        self.find_tree.pack(side="left", fill="both", expand=True)
        self.find_tree.bind("<<TreeviewSelect>>", self._on_finding_select)

        # Tab 3: ALL FINDINGS (Global Aggregated View Across Every Scanned Host)
        global_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(global_tab, text="🚨 All Findings (Global)")

        g_cols = ("severity", "host", "port", "service", "description")
        self.global_tree = ttk.Treeview(global_tab, columns=g_cols, show="headings")
        self.global_tree.heading("severity", text="SEVERITY", command=lambda: self._sort_treeview(self.global_tree, "severity"))
        self.global_tree.heading("host", text="HOST / IP", command=lambda: self._sort_treeview(self.global_tree, "host"))
        self.global_tree.heading("port", text="PORT", command=lambda: self._sort_treeview(self.global_tree, "port", numeric=True))
        self.global_tree.heading("service", text="SERVICE", command=lambda: self._sort_treeview(self.global_tree, "service"))
        self.global_tree.heading("description", text="CATEGORY & ALL DISCOVERED VULNERABILITIES (CLICK FOR REMEDIATION)", command=lambda: self._sort_treeview(self.global_tree, "description"))

        self.global_tree.column("severity", width=135, anchor="center", stretch=False)
        self.global_tree.column("host", width=210, anchor="w", stretch=False)
        self.global_tree.column("port", width=105, anchor="center", stretch=False)
        self.global_tree.column("service", width=120, anchor="w", stretch=False)
        self.global_tree.column("description", width=630, anchor="w")

        self.global_tree.tag_configure("CRITICAL", background="#451a24", foreground="#fca5a5")
        self.global_tree.tag_configure("HIGH", foreground="#fb923c")
        self.global_tree.tag_configure("MEDIUM", foreground="#facc15")
        self.global_tree.tag_configure("LOW", foreground="#38bdf8")
        self.global_tree.tag_configure("INFO", foreground="#cbd5e1")

        g_vsb = ttk.Scrollbar(global_tab, orient="vertical", command=self.global_tree.yview)
        g_hsb = ttk.Scrollbar(global_tab, orient="horizontal", command=self.global_tree.xview)
        self.global_tree.configure(yscrollcommand=g_vsb.set, xscrollcommand=g_hsb.set)
        g_vsb.pack(side="right", fill="y")
        g_hsb.pack(side="bottom", fill="x")
        self.global_tree.pack(side="left", fill="both", expand=True)
        self.global_tree.bind("<<TreeviewSelect>>", self._on_global_finding_select)

        # Tab 4: Omni Subnet Hosts
        hosts_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(hosts_tab, text="📡 Subnet Hosts")

        host_actions = ttk.Frame(hosts_tab, style="Panel.TFrame", padding=8)
        host_actions.pack(fill="x")
        tk.Button(
            host_actions,
            text="▶ Scan All Discovered Hosts",
            command=self._scan_all_discovered,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="left")
        tk.Label(
            host_actions,
            text="  Discovers devices via TCP, ICMP, ARP Broadcast, SSDP, mDNS, and WS-Discovery. Double-click any host to scan it.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 10),
        ).pack(side="left")

        h_cols = ("ip", "method", "mac", "vendor", "hostname")
        self.host_tree = ttk.Treeview(hosts_tab, columns=h_cols, show="headings")
        self.host_tree.heading("ip", text="IP ADDRESS", command=lambda: self._sort_treeview(self.host_tree, "ip"))
        self.host_tree.heading("method", text="DISCOVERY LAYERS", command=lambda: self._sort_treeview(self.host_tree, "method"))
        self.host_tree.heading("mac", text="MAC ADDRESS", command=lambda: self._sort_treeview(self.host_tree, "mac"))
        self.host_tree.heading("vendor", text="HARDWARE VENDOR", command=lambda: self._sort_treeview(self.host_tree, "vendor"))
        self.host_tree.heading("hostname", text="IDENTITY / MULTICAST / RDNS", command=lambda: self._sort_treeview(self.host_tree, "hostname"))

        self.host_tree.column("ip", width=155, anchor="w", stretch=False)
        self.host_tree.column("method", width=185, anchor="w", stretch=False)
        self.host_tree.column("mac", width=170, anchor="center", stretch=False)
        self.host_tree.column("vendor", width=175, anchor="w", stretch=False)
        self.host_tree.column("hostname", width=420, anchor="w")
        self.host_tree.bind("<Double-1>", self._select_discovered_host)
        self.host_tree.bind("<<TreeviewSelect>>", self._on_host_select)

        h_vsb = ttk.Scrollbar(hosts_tab, orient="vertical", command=self.host_tree.yview)
        h_hsb = ttk.Scrollbar(hosts_tab, orient="horizontal", command=self.host_tree.xview)
        self.host_tree.configure(yscrollcommand=h_vsb.set, xscrollcommand=h_hsb.set)
        h_vsb.pack(side="right", fill="y")
        h_hsb.pack(side="bottom", fill="x")
        self.host_tree.pack(side="left", fill="both", expand=True)

        # Tab 5: Visual Topology Map
        topo_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(topo_tab, text="🗺️ Topology Map")

        topo_bar = ttk.Frame(topo_tab, style="Panel.TFrame", padding=6)
        topo_bar.pack(fill="x")
        tk.Button(
            topo_bar,
            text="↻ Refresh Topology",
            command=self._draw_topology,
            bg=self.card,
            fg=self.accent,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left")
        tk.Label(
            topo_bar,
            text="  Interactive network graph of local host, omni-sweep discoveries, and scanned targets (click any node to inspect).",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 10),
        ).pack(side="left")

        self.topo_canvas = tk.Canvas(topo_tab, bg="#0d1526", highlightthickness=0)
        self.topo_canvas.pack(fill="both", expand=True)
        self.topo_canvas.bind("<Configure>", lambda _e: self._draw_topology())

        # Tab 6: Baseline Diff
        diff_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(diff_tab, text="📊 Baseline Diff")

        diff_bar = ttk.Frame(diff_tab, style="Panel.TFrame", padding=8)
        diff_bar.pack(fill="x")
        tk.Button(
            diff_bar,
            text="📂 Compare Active Host vs JSON File",
            command=self.compare_baseline,
            bg="#0284c7",
            fg="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            diff_bar,
            text="🔄 Compare Two Scanned Sessions",
            command=self.compare_two_sessions,
            bg=self.card,
            fg=self.yellow,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left", padx=(0, 10))
        self.diff_summary_lbl = tk.Label(
            diff_bar,
            text="Select a scanned host and compare against a baseline JSON or another session.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 9),
        )
        self.diff_summary_lbl.pack(side="left")

        d_cols = ("status", "port", "detail")
        self.diff_tree = ttk.Treeview(diff_tab, columns=d_cols, show="headings")
        self.diff_tree.heading("status", text="CHANGE", command=lambda: self._sort_treeview(self.diff_tree, "status"))
        self.diff_tree.heading("port", text="PORT / PROTO", command=lambda: self._sort_treeview(self.diff_tree, "port", numeric=True))
        self.diff_tree.heading("detail", text="COMPARISON DETAILS", command=lambda: self._sort_treeview(self.diff_tree, "detail"))

        self.diff_tree.column("status", width=165, anchor="center", stretch=False)
        self.diff_tree.column("port", width=130, anchor="center", stretch=False)
        self.diff_tree.column("detail", width=715, anchor="w")

        self.diff_tree.tag_configure("NEW", foreground="#f87171")
        self.diff_tree.tag_configure("CLOSED", foreground="#4ade80")
        self.diff_tree.tag_configure("CHANGED", foreground="#facc15")
        self.diff_tree.tag_configure("UNCHANGED", foreground="#94a3b8")

        d_vsb = ttk.Scrollbar(diff_tab, orient="vertical", command=self.diff_tree.yview)
        self.diff_tree.configure(yscrollcommand=d_vsb.set)
        d_vsb.pack(side="right", fill="y")
        self.diff_tree.pack(side="left", fill="both", expand=True)

        # Bottom Live Details & Remediation Inspector Drawer
        inspector_frame = ttk.Frame(right_pane, style="Panel.TFrame")
        right_pane.add(inspector_frame, minsize=185)

        insp_hdr = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_hdr.pack(fill="x", padx=10, pady=(6, 2))
        tk.Label(
            insp_hdr,
            text="🔬 LIVE SERVICE, VULNERABILITY & REMEDIATION INSPECTOR",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        tk.Button(
            insp_hdr,
            text="Copy Details",
            command=self._copy_inspector,
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
            cursor="hand2",
        ).pack(side="right")

        insp_body = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_body.pack(fill="both", expand=True, padx=10, pady=(2, 8))

        self.inspector_text = tk.Text(
            insp_body,
            height=9,
            bg="#0d1526",
            fg=self.fg,
            font=("Consolas", self.font_size),
            wrap="word",
            padx=12,
            pady=10,
            relief="flat",
            state="disabled",
        )
        i_vsb = ttk.Scrollbar(insp_body, orient="vertical", command=self.inspector_text.yview)
        self.inspector_text.configure(yscrollcommand=i_vsb.set)
        i_vsb.pack(side="right", fill="y")
        self.inspector_text.pack(side="left", fill="both", expand=True)

        self.inspector_text.tag_configure("key", foreground="#38bdf8", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("crit", foreground="#f87171", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("warn", foreground="#facc15", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("good", foreground="#4ade80", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("dim", foreground="#94a3b8")

        # Bottom Progress & Status Bar
        bottom = ttk.Frame(self.root)
        bottom.pack(fill="x", padx=18, pady=(4, 12))

        self.progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(0, 4))

        self.status_var = tk.StringVar(value="Ready. Enter target IP(s)/hostname(s), choose a scan profile or custom Nmap flags, or run Omni Subnet Sweep.")
        ttk.Label(bottom, textvariable=self.status_var, style="Sub.TLabel").pack(side="left")

    def _on_tab_changed(self, _event=None):
        tab_idx = self.notebook.index(self.notebook.select())
        if tab_idx == 4:
            self.root.after(20, self._draw_topology)

    def _apply_nmap_preset(self, flag_preset: str):
        self.nmap_flags_var.set(flag_preset)
        for _, label in self.MODES:
            if label.startswith("10 -"):
                self.mode_var.set(label)
                break
        self.nmap_flags_entry.focus_set()
        self.status_var.set(f"Loaded Custom Nmap Profile: {flag_preset}")

    def _run_custom_nmap_profile(self):
        for _, label in self.MODES:
            if label.startswith("10 -"):
                self.mode_var.set(label)
                break
        self.start_scan()

    def _load_custom_cve_json(self):
        path = filedialog.askopenfilename(
            title="Load Offline CVE Signature JSON",
            filetypes=[("JSON Signature Files", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                entries = json.load(f)
            if not isinstance(entries, list):
                raise ValueError("JSON root must be a list of signature objects.")
            loaded = []
            for entry in entries:
                pat = entry.get("pattern", "")
                sev = str(entry.get("severity", "MEDIUM")).upper()
                desc = entry.get("description", "")
                rem = entry.get("remediation", "")
                if pat and desc:
                    re.compile(pat)
                    loaded.append((pat, sev if sev in SEVERITY_WEIGHTS else "MEDIUM", desc, rem))
            CUSTOM_CVE_RULES.clear()
            CUSTOM_CVE_RULES.extend(loaded)
            self.custom_rules_lbl.config(
                text=f"Signatures: {len(CVE_RULES)} built-in + {len(CUSTOM_CVE_RULES)} custom",
                fg=self.green,
            )
            self.status_var.set(f"Loaded {len(loaded)} custom vulnerability signature(s) from {os.path.basename(path)}.")
        except Exception as exc:
            messagebox.showerror("Invalid CVE JSON", f"Could not load signature ruleset: {exc}")

    def _sort_treeview(self, tv: ttk.Treeview, col: str, numeric: bool = False):
        key = (id(tv), col)
        reverse = not self.sort_state.get(key, False)
        self.sort_state[key] = reverse

        rows = [(tv.set(k, col), k) for k in tv.get_children("")]

        def sort_key(pair):
            val = pair[0]
            if numeric:
                m = re.match(r"(\d+)", val)
                return int(m.group(1)) if m else 0
            return val.lower()

        rows.sort(key=sort_key, reverse=reverse)
        for index, (_, k) in enumerate(rows):
            tv.move(k, "", index)

    def _show_port_context_menu(self, event):
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        self.tree.selection_set(row_id)
        vals = self.tree.item(row_id, "values")
        if not vals or not self.active_session_key:
            return

        port_num = int(vals[0].split("/")[0])
        rep = self.sessions[self.active_session_key]["report"]
        host = rep["target"]
        ip = rep["ip"]

        menu = tk.Menu(self.root, tearoff=0, bg=self.card, fg=self.fg, activebackground="#0284c7", activeforeground="#ffffff")
        menu.add_command(
            label=f"🌐 Open http://{host}:{port_num} in Browser",
            command=lambda: webbrowser.open(f"http://{host}:{port_num}"),
        )
        menu.add_command(
            label=f"🔒 Open https://{host}:{port_num} in Browser",
            command=lambda: webbrowser.open(f"https://{host}:{port_num}"),
        )
        menu.add_separator()
        menu.add_command(
            label=f"📋 Copy: curl -I -k http://{host}:{port_num}",
            command=lambda: self._copy_cmd(f"curl -I -k http://{host}:{port_num}"),
        )
        if port_num == 22:
            menu.add_command(
                label=f"📋 Copy: ssh user@{ip}",
                command=lambda: self._copy_cmd(f"ssh user@{ip}"),
            )
        menu.add_command(
            label=f"📋 Copy: nmap -sV --script vuln -p {port_num} {ip}",
            command=lambda: self._copy_cmd(f"nmap -sV --script vuln -p {port_num} {ip}"),
        )
        menu.tk_popup(event.x_root, event.y_root)

    def _copy_cmd(self, cmd: str):
        self.root.clipboard_clear()
        self.root.clipboard_append(cmd)
        self.status_var.set(f"Copied command: {cmd}")

    def _draw_topology(self):
        c = self.topo_canvas
        c.delete("all")
        self.root.update_idletasks()
        w = max(620, c.winfo_width())
        h = max(350, c.winfo_height())
        cx, cy = w // 2, h // 2

        nodes = {}
        for ip_f, method, rdns in self.discovered_lan:
            nodes[ip_f] = {
                "label": ip_f,
                "sub": rdns if rdns != "-" else method,
                "ports": [],
                "risk": 0,
                "session_key": None,
            }

        for skey, sess in self.sessions.items():
            rep = sess["report"]
            ip = rep["ip"]
            r_score = rep.get("risk_score", 0)
            nodes[ip] = {
                "label": rep["target"],
                "sub": ip if rep["target"] != ip else rep["os_guess"],
                "ports": rep["ports"],
                "risk": r_score,
                "session_key": skey,
            }

        c.create_oval(cx - 48, cy - 48, cx + 48, cy + 48, fill="#0284c7", outline="#38bdf8", width=3)
        c.create_text(cx, cy - 9, text="LOCAL HOST", fill="#ffffff", font=("Segoe UI", 9, "bold"))
        c.create_text(cx, cy + 10, text=self.local_ip or "127.0.0.1", fill="#e0f2fe", font=("Consolas", 9))

        if not nodes:
            c.create_text(
                cx,
                cy + 88,
                text="Run Omni Subnet Sweep or any Target Scan to populate the live interactive network topology.",
                fill=self.muted,
                font=("Segoe UI", 10),
            )
            return

        node_list = list(nodes.values())
        count = len(node_list)
        rx = min(w * 0.37, 430)
        ry = min(h * 0.35, 255)

        for idx, nd in enumerate(node_list):
            angle = (2 * math.pi * idx / count) - (math.pi / 2)
            nx = cx + rx * math.cos(angle)
            ny = cy + ry * math.sin(angle)

            line_col = "#f87171" if nd["risk"] > 0 else ("#4ade80" if nd["ports"] else "#334155")
            c.create_line(cx, cy, nx, ny, fill=line_col, width=2, dash=(4, 3) if not nd["ports"] else None)

            fill_col = "#3b1822" if nd["risk"] > 0 else ("#1e3a5f" if nd["ports"] else self.card)
            out_col = "#f87171" if nd["risk"] > 0 else ("#4ade80" if nd["ports"] else "#64748b")

            tag_id = f"node_{idx}"
            c.create_rectangle(nx - 78, ny - 27, nx + 78, ny + 27, fill=fill_col, outline=out_col, width=2, tags=(tag_id,))
            c.create_text(nx, ny - 10, text=nd["label"][:18], fill="#ffffff", font=("Consolas", 9, "bold"), tags=(tag_id,))
            sub_txt = f"🟢 {len(nd['ports'])} • ⚡ Risk {nd['risk']}" if nd["ports"] else nd["sub"][:22]
            c.create_text(nx, ny + 10, text=sub_txt, fill="#cbd5e1", font=("Segoe UI", 8), tags=(tag_id,))

            if nd["ports"]:
                badges = ", ".join(f"{p['port']}/{p['service']}" for p in nd["ports"][:3])
                if len(nd["ports"]) > 3:
                    badges += f" +{len(nd['ports']) - 3}"
                c.create_text(nx, ny + 39, text=badges, fill="#38bdf8", font=("Consolas", 8))

            if nd["session_key"]:
                skey = nd["session_key"]
                c.tag_bind(tag_id, "<Button-1>", lambda _e, k=skey: self._jump_to_session(k))
            else:
                ip_target = nd["label"]
                c.tag_bind(tag_id, "<Button-1>", lambda _e, t=ip_target: self._load_node_target(t))

    def _load_node_target(self, target_ip: str):
        self.target_var.set(target_ip)
        self.status_var.set(f"Topology node selected: {target_ip}. Click Start Scan to audit.")

    def _jump_to_session(self, key: str):
        if key in self.sessions:
            self.session_tree.selection_set(key)
            self.active_session_key = key
            self._render_session(key)
            self.notebook.select(0)

    def _set_inspector_lines(self, segments):
        self.inspector_text.config(state="normal")
        self.inspector_text.delete("1.0", "end")
        for text, tag in segments:
            if tag:
                self.inspector_text.insert("end", text, tag)
            else:
                self.inspector_text.insert("end", text)
        self.inspector_text.config(state="disabled")

    def _render_inspector_welcome(self):
        self._set_inspector_lines([
            ("Emoji Legend: ", "key"),
            ("🚨 CRITICAL  |  🔥 HIGH  |  ⚠️ MEDIUM  |  ℹ️ LOW  |  📝 INFO\n", "warn"),
            ("Categories  : ", "key"),
            ("💥 [CVE]  |  🔑 [EXPOSURE]  |  🔒 [TLS/CERT]  |  🌐 [WEB/API]  |  🧱 [FIREWALL]  |  🛡️ [SERVICE]\n", "dim"),
            ("Nmap Flags  : ", "key"),
            ("Use Mode 10 with flags like -sS, -sT, -sU, -sF, -sN, -sX, -sA, -Pn, -T0..-T5, -p 22,80,443, --script vuln\n\n", "good"),
            ("Click any row in ", "dim"),
            ("Open Ports", "key"),
            (", ", "dim"),
            ("Host Findings", "key"),
            (", or ", "dim"),
            ("All Findings (Global)", "key"),
            (" to inspect full banners and defensive remediation commands.", "dim"),
        ])

    def _copy_inspector(self):
        content = self.inspector_text.get("1.0", "end").strip()
        if content:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            self.status_var.set("Copied inspector details to clipboard.")

    def _strip_finding_prefixes(self, text: str) -> str:
        return re.sub(r"^[^\w/]+\s*\[[A-Z/]+\]\s*", "", text).strip()

    def _render_port_in_inspector(self, item: dict, host_label: str = "", focus_finding: tuple[str, str] | None = None):
        segs = []
        if focus_finding:
            f_sev_raw, f_desc_raw = focus_finding
            clean_sev = f_sev_raw.split()[-1].upper()
            clean_desc = self._strip_finding_prefixes(f_desc_raw)
            custom_map = item.get("custom_remediations", {})
            rem_text = lookup_remediation(clean_desc, custom_map.get(clean_desc, ""))
            tag = "crit" if clean_sev in ("CRITICAL", "HIGH") else ("warn" if clean_sev == "MEDIUM" else "key")
            segs.extend([
                ("🎯 Selected Finding : ", "key"),
                (f"[{format_severity_badge(clean_sev)}] {format_finding_label(clean_desc)}\n", tag),
                ("🛠️ Remediation Step : ", "good"),
                (f"{rem_text}\n", None),
                ("-" * 70 + "\n", "dim"),
            ])

        if host_label:
            segs.extend([("🖥️ Target Host      : ", "key"), (f"{host_label}\n", "good")])
        st_lbl = item.get("state", "open").upper()
        segs.extend([
            ("🔌 Port / Protocol  : ", "key"),
            (f"{item['port']}/{item['proto'].upper()} (🟢 {st_lbl})\n", "good"),
            ("⚙️ Service          : ", "key"),
            (f"{item['service'] or 'unknown'}\n", None),
            ("📦 Product Version  : ", "key"),
            (f"{item['product'] or 'Not identified'}\n", None),
        ])
        if item.get("title"):
            segs.extend([("🌐 Web Page Title   : ", "key"), (f"{item['title']}\n", None)])
        if item.get("tls"):
            t = item["tls"]
            segs.extend([
                ("🔒 TLS Security     : ", "key"),
                (f"{t['tls_version']}  •  Cipher: {t['cipher']}\n", None),
                ("📜 Certificate CN   : ", "key"),
                (f"{t['cn'] or 'N/A'}  (Issuer: {t.get('issuer') or 'N/A'}  •  Expires: {t.get('not_after') or 'N/A'})\n", None),
            ])
        if item.get("findings"):
            segs.append(("\n🚨 All Security & CVE Findings on This Port:\n", "key"))
            custom_map = item.get("custom_remediations", {})
            for sev, desc in item["findings"]:
                tag = "crit" if sev in ("CRITICAL", "HIGH") else ("warn" if sev == "MEDIUM" else "key")
                segs.append((f"  [{format_severity_badge(sev)}] ", tag))
                segs.append((f"{format_finding_label(desc)}\n", None))
                segs.append(("     🛠️ Fix: ", "good"))
                segs.append((f"{lookup_remediation(desc, custom_map.get(desc, ''))}\n", "dim"))

        segs.append(("\n📄 Full Raw Banner / Headers:\n", "key"))
        segs.append(("-" * 70 + "\n", "dim"))
        segs.append((item.get("full_banner") or item.get("banner") or "(No banner data captured)", None))
        self._set_inspector_lines(segs)

    def _on_port_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        port_proto = vals[0]
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_proto),
            None,
        )
        if match:
            self._render_port_in_inspector(match, self.active_session_key or "")

    def _on_finding_select(self, _event=None):
        sel = self.find_tree.selection()
        if not sel:
            return
        vals = self.find_tree.item(sel[0], "values")
        if not vals:
            return
        f_sev, port_lbl, f_desc = vals[0], vals[1].upper(), vals[2]
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_lbl),
            None,
        )
        if match:
            self._render_port_in_inspector(match, self.active_session_key or "", focus_finding=(f_sev, f_desc))

    def _on_global_finding_select(self, _event=None):
        sel = self.global_tree.selection()
        if not sel:
            return
        vals = self.global_tree.item(sel[0], "values")
        if not vals:
            return
        f_sev, host_key, port_lbl, _, f_desc = vals[0], vals[1], vals[2].upper(), vals[3], vals[4]
        sess = self.sessions.get(host_key)
        if sess:
            match = next(
                (r for r in sess["full_items"] if f"{r['port']}/{r['proto'].upper()}" == port_lbl),
                None,
            )
            if match:
                self._render_port_in_inspector(match, host_key, focus_finding=(f_sev, f_desc))

    def _on_host_select(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals:
            self._set_inspector_lines([
                ("📡 Discovered LAN Host : ", "key"),
                (f"{vals[0]}\n", "good"),
                ("🔎 Discovery Protocols : ", "key"),
                (f"{vals[1]}\n", None),
                ("🏷️ MAC Address         : ", "key"),
                (f"{vals[2]}\n", None),
                ("🏭 Hardware Vendor     : ", "key"),
                (f"{vals[3]}\n", None),
                ("📛 Identity / Multicast: ", "key"),
                (f"{vals[4]}\n\n", None),
                ("Double-click this row to load it as your active vulnerability scan target.", "dim"),
            ])

    def _fill_gateway(self):
        if self.gw:
            self.target_var.set(self.gw)
        elif self.auto_cidr:
            self.target_var.set(self.auto_cidr)
        else:
            self.target_var.set("127.0.0.1")

    def _on_mode_change(self, _event=None):
        code = self._selected_mode_code()
        if code == "9":
            self.ports_entry.focus_set()
        elif code == "10":
            if not self.nmap_flags_var.get().strip():
                self.nmap_flags_var.set("-sS -sV -T4 -p 21,22,80,443,445,3389,8080")
            self.nmap_flags_entry.focus_set()

    def _selected_mode_code(self) -> str:
        val = self.mode_var.get()
        for code, label in self.MODES:
            if label == val:
                return code.lower()
        return "2"

    def _select_discovered_host(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals:
            self.target_var.set(vals[0])
            self.notebook.select(0)
            self.status_var.set(f"Selected target {vals[0]}. Choose a scan profile and click Start Scan.")

    def _scan_all_discovered(self):
        if self.scanning:
            return
        ips = [self.host_tree.item(row, "values")[0] for row in self.host_tree.get_children()]
        if not ips:
            messagebox.showinfo("No Hosts", "Run Omni Subnet Sweep first to discover LAN hosts.")
            return
        self.target_var.set(", ".join(ips))
        self.start_scan()

    def _on_session_select(self, _event=None):
        if self.scanning:
            return
        sel = self.session_tree.selection()
        if not sel:
            return
        key = sel[0]
        if key in self.sessions:
            self.active_session_key = key
            self._render_session(key)

    def _render_session(self, key: str):
        sess = self.sessions[key]
        rep = sess["report"]
        self.live_items = list(sess["full_items"])
        self.os_lbl.config(text=f"🖥️ OS: {rep['os_guess']} [{sess['os_conf']}]")
        self.risk_lbl.config(text=f"⚡ Risk: {rep.get('risk_score', 0)}")
        self.open_lbl.config(text=f"🟢 Open: {len(rep['ports'])}")
        self.time_lbl.config(text=f"⏱️ {rep['duration_seconds']:.2f}s")
        self._apply_filter()
        if self.live_items:
            self._render_port_in_inspector(self.live_items[0], key)
        has_ports = bool(rep["ports"])
        self.export_json_btn.config(state="normal" if has_ports else "disabled")
        self.export_html_btn.config(state="normal" if has_ports else "disabled")
        self.diff_btn.config(state="normal" if self.sessions else "disabled")
        self.export_all_btn.config(state="normal" if self.sessions else "disabled")

    def _refresh_global_findings(self, q: str = ""):
        for r in self.global_tree.get_children():
            self.global_tree.delete(r)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        rows = []
        for host_key, sess in self.sessions.items():
            for item in sess["full_items"]:
                plbl = f"{item['port']}/{item['proto'].upper()}"
                svc = item["service"] or "unknown"
                for sev, desc in item.get("findings", []):
                    sev_disp = format_severity_badge(sev)
                    desc_disp = format_finding_label(desc)
                    blob = f"{sev_disp} {host_key} {plbl} {svc} {desc_disp}".lower()
                    if not q or q in blob:
                        rows.append((sev_order.get(sev, 9), sev, sev_disp, host_key, plbl, svc, desc_disp))

        rows.sort(key=lambda x: (x[0], x[3], x[4]))
        for _, raw_sev, sev_disp, host_key, plbl, svc, desc_disp in rows:
            self.global_tree.insert("", "end", values=(sev_disp, host_key, plbl, svc, desc_disp), tags=(raw_sev,))
        self.global_find_lbl.config(text=f"🚨 All Findings: {len(rows)}")

    def _apply_filter(self):
        q = self.filter_var.get().strip().lower()
        for r in self.tree.get_children():
            self.tree.delete(r)
        for r in self.find_tree.get_children():
            self.find_tree.delete(r)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_f = []

        for idx, item in enumerate(self.live_items):
            blob = (
                f"{item['port']} {item['proto']} {item.get('state','open')} {item['service']} "
                f"{item['product']} {item['title']} {item['banner']}"
            ).lower()
            if not q or q in blob:
                self._insert_port_row(item, idx)
            for sev, desc in item.get("findings", []):
                sev_disp = format_severity_badge(sev)
                desc_disp = format_finding_label(desc)
                f_blob = f"{sev_disp} {item['port']}/{item['proto']} {desc_disp}".lower()
                if not q or q in f_blob:
                    all_f.append((sev_order.get(sev, 9), sev, sev_disp, f"{item['port']}/{item['proto'].upper()}", desc_disp))

        all_f.sort(key=lambda x: (x[0], x[3]))
        for _, raw_sev, sev_disp, plbl, desc_disp in all_f:
            self.find_tree.insert("", "end", values=(sev_disp, plbl, desc_disp), tags=(raw_sev,))
        self.find_lbl.config(text=f"⚠️ Host Findings: {len(all_f)}")
        self._refresh_global_findings(q)

        # Also filter Baseline Diff rows if populated
        if self.diff_rows_cache:
            for r in self.diff_tree.get_children():
                self.diff_tree.delete(r)
            for st_lbl, plbl, detail, tag in self.diff_rows_cache:
                if not q or q in f"{st_lbl} {plbl} {detail}".lower():
                    self.diff_tree.insert("", "end", values=(st_lbl, plbl, detail), tags=(tag,))

    def clear_results(self):
        if self.scanning:
            return
        for tv in (self.tree, self.find_tree, self.global_tree, self.diff_tree, self.session_tree, self.host_tree):
            for item in tv.get_children():
                tv.delete(item)
        self.sessions.clear()
        self.discovered_lan.clear()
        self.diff_rows_cache.clear()
        self.active_session_key = None
        self.live_items.clear()
        self.live_findings_count = 0
        self.progress["value"] = 0
        self.os_lbl.config(text="🖥️ OS: —")
        self.risk_lbl.config(text="⚡ Risk: 0")
        self.open_lbl.config(text="🟢 Open: 0")
        self.find_lbl.config(text="⚠️ Host Findings: 0")
        self.global_find_lbl.config(text="🚨 All Findings: 0")
        self.time_lbl.config(text="⏱️ 0.00s")
        self.export_json_btn.config(state="disabled")
        self.export_html_btn.config(state="disabled")
        self.export_all_btn.config(state="disabled")
        self.diff_btn.config(state="disabled")
        self._render_inspector_welcome()
        self._draw_topology()
        self.status_var.set("Cleared all sessions, subnet hosts, and findings.")

    def _set_running_state(self, running: bool):
        self.scanning = running
        self.start_btn.config(state="disabled" if running else "normal")
        self.sweep_btn.config(state="disabled" if running else "normal")
        self.stop_btn.config(state="normal" if running else "disabled")
        if running:
            self.export_json_btn.config(state="disabled")
            self.export_html_btn.config(state="disabled")
            self.export_all_btn.config(state="disabled")
            self.diff_btn.config(state="disabled")

    def stop_scan(self):
        if self.scanning:
            self.stop_event.set()
            self.stop_btn.config(state="disabled")
            self.status_var.set("Cancelling remaining tasks...")

    def start_subnet_sweep(self):
        if self.scanning:
            return
        raw = self.target_var.get().strip()
        cidr = raw if "/" in raw else self.auto_cidr
        if not cidr:
            messagebox.showwarning("Omni Subnet Sweep", "Enter an IPv4 CIDR block (e.g., 192.168.1.0/24).")
            return

        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            messagebox.showerror("Invalid CIDR", f"'{cidr}' is not a valid IPv4 CIDR network.")
            return

        if net.version != 4 or net.num_addresses > 1026:
            messagebox.showwarning("CIDR Limit", "Subnet sweep supports IPv4 networks up to /22 (1024 hosts).")
            return

        for item in self.host_tree.get_children():
            self.host_tree.delete(item)

        self.notebook.select(3)
        self.stop_event.clear()
        self._set_running_state(True)
        self.progress["value"] = 0
        self.status_var.set(f"Running Omni Discovery (TCP + ICMP + ARP + SSDP + mDNS + WSD) on {net}...")

        threading.Thread(target=self._worker_subnet, args=(net,), daemon=True).start()

    def _worker_subnet(self, net):
        t0 = datetime.now()
        hosts = [str(ip) for ip in net.hosts()]
        probes = [80, 443, 22, 445, 135, 3389, 8080, 53, 21, 23, 554, 5000, 8443]
        tcp_icmp_hits = {}
        checked = 0

        mcast_ex = ThreadPoolExecutor(max_workers=4)
        f_arp = mcast_ex.submit(arp_broadcast_sweep, str(net), 1.8)
        f_ssdp = mcast_ex.submit(ssdp_multicast_discover, 1.8)
        f_mdns = mcast_ex.submit(mdns_multicast_discover, 1.8)
        f_wsd = mcast_ex.submit(ws_discovery_cameras, 1.8)

        def chk(ip_s):
            if self.stop_event.is_set():
                return None
            for p in probes:
                if self.stop_event.is_set():
                    return None
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.22)
                        if s.connect_ex((ip_s, p)) == 0:
                            return ip_s, f"TCP:{p}"
                except OSError:
                    pass
            if icmp_ping(ip_s, 0.35):
                return ip_s, "ICMP"
            return None

        ex = ThreadPoolExecutor(max_workers=safe_workers(200, min_floor=32))
        try:
            futs = [ex.submit(chk, h) for h in hosts]
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                checked += 1
                r = f.result()
                if r:
                    tcp_icmp_hits[r[0]] = r[1]
                if checked % 16 == 0 or checked == len(hosts):
                    pct = (checked / max(1, len(hosts))) * 90
                    self.ui_queue.put(("progress", pct, f"Omni Sweep {net}: {checked}/{len(hosts)} probed • Active: {len(tcp_icmp_hits)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        arp_map = f_arp.result()
        ssdp_map = f_ssdp.result()
        mdns_map = f_mdns.result()
        wsd_map = f_wsd.result()
        mcast_ex.shutdown(wait=False)

        candidate_ips = set(tcp_icmp_hits) | set(ssdp_map) | set(mdns_map) | set(wsd_map)
        for ip_a in arp_map:
            try:
                addr_obj = ipaddress.ip_address(ip_a)
                if addr_obj.version == 4 and addr_obj in net:
                    candidate_ips.add(ip_a)
            except ValueError:
                pass

        live = []
        for ip_f in sorted(candidate_ips, key=lambda x: ipaddress.ip_address(x)):
            layers = []
            identities = []
            if ip_f in tcp_icmp_hits:
                layers.append(tcp_icmp_hits[ip_f])
            if ip_f in arp_map:
                layers.append("ARP")
            if ip_f in ssdp_map:
                layers.append("SSDP")
                identities.append(ssdp_map[ip_f])
            if ip_f in mdns_map:
                layers.append("mDNS")
                identities.append(mdns_map[ip_f])
            if ip_f in wsd_map:
                layers.append("WSD")
                identities.append(wsd_map[ip_f])

            rdns = fast_rdns(ip_f, 0.25)
            if rdns != "-":
                identities.insert(0, rdns)

            live.append((ip_f, " + ".join(layers) or "ARP", " | ".join(identities) or "-"))

        el = (datetime.now() - t0).total_seconds()
        self.ui_queue.put(("subnet_done", live, arp_map, el))

    def start_scan(self):
        if self.scanning:
            return

        raw_targets = self.target_var.get().strip()
        if not raw_targets:
            messagebox.showwarning("Target Required", "Enter one or more target IPs/hostnames (comma-separated) or a CIDR block.")
            return
        if "/" in raw_targets and "," not in raw_targets:
            self.start_subnet_sweep()
            return

        targets = [t.strip() for t in raw_targets.split(",") if t.strip() and "/" not in t]
        if not targets:
            messagebox.showwarning("Invalid Target", "Provide valid hostnames or IP addresses.")
            return

        mode_ch = self._selected_mode_code()
        custom_ports = None
        custom_nmap_cfg = None

        if mode_ch == "9":
            custom_ports = parse_ports(self.ports_var.get())
            if not custom_ports:
                messagebox.showwarning("Custom Ports", "Enter valid ports or ranges (e.g., 22,80,443,8000-8100).")
                return
        elif mode_ch == "10":
            flag_txt = self.nmap_flags_var.get().strip()
            if not flag_txt:
                messagebox.showwarning(
                    "Custom Nmap Flags",
                    "Enter Nmap-style flags (e.g., -sS -sV -T4 -p 22,80,443,8080) or click a preset button.",
                )
                return
            custom_nmap_cfg = parse_custom_nmap_command(flag_txt)

        if mode_ch in ("s", "f", "k") and not IS_ROOT:
            messagebox.showinfo(
                "Root Privileges Note",
                "Raw TCP flag scans (-sS / -sF / -sN / -sX / -sA) require root privileges.\n"
                "Run with `sudo python3 deeppymap_gui.py` for raw packets, or DeepPyMap will fall back to TCP Connect.",
            )

        override_threads = None
        if self.threads_var.get().strip():
            try:
                override_threads = max(1, int(self.threads_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Threads", "Threads must be a positive integer.")
                return

        override_timeout = None
        if self.timeout_var.get().strip():
            try:
                override_timeout = max(0.05, float(self.timeout_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Timeout", "Timeout must be a positive number.")
                return

        enable_nvd = bool(self.nvd_var.get()) or (custom_nmap_cfg["enable_nvd"] if custom_nmap_cfg else False)
        nvd_key = self.nvd_key_var.get().strip()

        self.notebook.select(0)
        self.stop_event.clear()
        self._set_running_state(True)

        threading.Thread(
            target=self._worker_multi_scan,
            args=(targets, mode_ch, custom_ports, custom_nmap_cfg, override_threads, override_timeout, enable_nvd, nvd_key),
            daemon=True,
        ).start()

    def _run_udp_pool(self, tip, fam, timeout, found_items, prefix_lbl):
        ex = ThreadPoolExecutor(max_workers=len(UDP_PROBES))
        try:
            futs = [
                ex.submit(_probe_single_udp, tip, fam, p, pay, timeout, self.stop_event)
                for p, pay in UDP_PROBES.items()
            ]
            done = 0
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                done += 1
                item = f.result()
                if item:
                    found_items.append(item)
                    self.ui_queue.put(("port_found", item))
                self.ui_queue.put(("progress", (done / len(UDP_PROBES)) * 100, f"{prefix_lbl} UDP probe: {done}/{len(UDP_PROBES)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def _worker_multi_scan(
        self,
        targets,
        mode_ch,
        custom_ports,
        custom_nmap_cfg,
        override_threads,
        override_timeout,
        enable_nvd,
        nvd_key,
    ):
        total_targets = len(targets)
        for idx, target in enumerate(targets, 1):
            if self.stop_event.is_set():
                break

            prefix_lbl = f"[{idx}/{total_targets}] {target}:" if total_targets > 1 else f"{target}:"
            self.ui_queue.put(("host_start", target, prefix_lbl))

            try:
                tip, fam = resolve_target(target)
            except Exception as exc:
                self.ui_queue.put(("host_error", f"Could not resolve '{target}': {exc}"))
                continue

            t0 = datetime.now()
            found_items = []
            scan_tech = "connect"

            if mode_ch == "6":
                scan_tech = "udp"
                self.ui_queue.put(("progress", 5, f"{prefix_lbl} Probing 10 UDP services on {tip}..."))
                self._run_udp_pool(tip, fam, override_timeout or 1.2, found_items, prefix_lbl)
                os_g, os_conf = "UDP Probe Only", "N/A"
            else:
                deep, jitter, include_udp = True, 0.0, False
                if mode_ch == "a":
                    ports, threads, to, include_udp = list(range(1, 65536)), 450, 0.5, True
                elif mode_ch == "1":
                    ports, threads, to, deep = QUICK_PORTS, 50, 0.5, False
                elif mode_ch == "2":
                    ports, threads, to = list(range(1, 1025)), 200, 0.5
                elif mode_ch == "3":
                    ports, threads, to = list(range(1, 65536)), 400, 0.5
                elif mode_ch == "4":
                    ports, threads, to = WEB_PORTS, 35, 0.8
                elif mode_ch == "5":
                    ports, threads, to = DB_PORTS, 40, 0.8
                elif mode_ch == "i":
                    ports, threads, to = IOT_PORTS, 45, 0.75
                elif mode_ch == "c":
                    ports, threads, to = CLOUD_PORTS, 45, 0.75
                elif mode_ch == "s":
                    ports, threads, to = list(range(1, 1025)), 220, 0.55
                    scan_tech = "syn" if IS_ROOT else "connect"
                elif mode_ch == "f":
                    ports, threads, to, deep = QUICK_PORTS, 40, 0.85, False
                    scan_tech = "fin" if IS_ROOT else "connect"
                elif mode_ch == "k":
                    ports, threads, to, deep = QUICK_PORTS, 60, 0.65, False
                    scan_tech = "ack" if IS_ROOT else "connect"
                elif mode_ch == "7":
                    ports = list(QUICK_PORTS)
                    random.shuffle(ports)
                    threads, to, jitter = 5, 1.5, 0.4
                elif mode_ch == "9":
                    ports, threads, to = custom_ports, 200, 0.6
                elif mode_ch == "10" and custom_nmap_cfg:
                    ports = list(custom_nmap_cfg["ports"])
                    if custom_nmap_cfg["shuffle"]:
                        random.shuffle(ports)
                    threads = custom_nmap_cfg["threads"]
                    to = custom_nmap_cfg["timeout"]
                    jitter = custom_nmap_cfg["jitter"]
                    deep = custom_nmap_cfg["deep"]
                    include_udp = custom_nmap_cfg["include_udp"]
                    req_tech = custom_nmap_cfg["scan_tech"]
                    scan_tech = req_tech if (req_tech == "connect" or IS_ROOT) else "connect"
                else:
                    ports, threads, to = QUICK_PORTS, 50, 0.5

                if override_threads:
                    threads = override_threads
                if override_timeout:
                    to = override_timeout

                tot = len(ports)
                done = 0
                self.ui_queue.put(
                    ("progress", 0, f"{prefix_lbl} [{scan_tech.upper()}] Scanning {tot} TCP ports ({tip})...")
                )

                ex = ThreadPoolExecutor(max_workers=safe_workers(threads))
                try:
                    futs = [
                        ex.submit(
                            scan_port,
                            tip,
                            fam,
                            target,
                            p,
                            to,
                            jitter,
                            deep,
                            self.stop_event,
                            enable_nvd,
                            nvd_key,
                            scan_tech,
                        )
                        for p in ports
                    ]
                    for f in as_completed(futs):
                        if self.stop_event.is_set():
                            for pending in futs:
                                pending.cancel()
                            break
                        done += 1
                        item = f.result()
                        if item:
                            found_items.append(item)
                            self.ui_queue.put(("port_found", item))
                        if done % 50 == 0 or done == tot:
                            el_now = max(0.01, (datetime.now() - t0).total_seconds())
                            rate = int(done / el_now)
                            pct = (done / tot) * 100
                            self.ui_queue.put(
                                (
                                    "progress",
                                    pct,
                                    f"{prefix_lbl} [{scan_tech.upper()}] {done}/{tot} ({pct:.1f}%) • {rate} p/s • Found: {len(found_items)}",
                                )
                            )
                finally:
                    ex.shutdown(wait=False, cancel_futures=True)

                if include_udp and not self.stop_event.is_set():
                    self.ui_queue.put(("progress", 99, f"{prefix_lbl} Running UDP probes on {tip}..."))
                    self._run_udp_pool(tip, fam, 1.2, found_items, prefix_lbl)

                found_items.sort(key=lambda x: (x["proto"], x["port"]))
                os_g, os_conf = guess_os(
                    [x["banner"] for x in found_items],
                    [x["port"] for x in found_items if x["proto"] == "tcp"],
                )

            el = (datetime.now() - t0).total_seconds()
            risk_score = compute_risk_score(found_items)
            export_ports = [
                {k: v for k, v in item.items() if k not in ("full_banner", "custom_remediations")}
                for item in found_items
            ]
            rep = {
                "target": target,
                "ip": tip,
                "mode": mode_ch,
                "technique": scan_tech,
                "os_guess": os_g,
                "risk_score": risk_score,
                "duration_seconds": round(el, 2),
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "ports": export_ports,
            }
            self.ui_queue.put(("host_done", rep, os_conf, found_items))

        self.ui_queue.put(("batch_done", total_targets))

    def _refresh_session_sidebar(self):
        for r in self.session_tree.get_children():
            self.session_tree.delete(r)
        ordered = sorted(
            self.sessions.items(),
            key=lambda kv: kv[1]["report"].get("risk_score", 0),
            reverse=True,
        )
        for key, sess in ordered:
            rep = sess["report"]
            self.session_tree.insert(
                "",
                "end",
                iid=key,
                values=(rep["target"], len(rep["ports"]), rep.get("risk_score", 0)),
            )
        if self.active_session_key and self.session_tree.exists(self.active_session_key):
            self.session_tree.selection_set(self.active_session_key)

    def _poll_queue(self):
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]

                if kind == "progress":
                    _, pct, text = msg
                    self.progress["value"] = pct
                    self.status_var.set(text)

                elif kind == "host_start":
                    _, target, prefix_lbl = msg
                    for r in self.tree.get_children():
                        self.tree.delete(r)
                    for r in self.find_tree.get_children():
                        self.find_tree.delete(r)
                    self.live_items.clear()
                    self.live_findings_count = 0
                    self.os_lbl.config(text=f"🖥️ OS: Scanning {target}...")
                    self.risk_lbl.config(text="⚡ Risk: 0")
                    self.open_lbl.config(text="🟢 Open: 0")
                    self.find_lbl.config(text="⚠️ Host Findings: 0")
                    self.status_var.set(f"{prefix_lbl} Resolving...")

                elif kind == "port_found":
                    item = msg[1]
                    idx = len(self.live_items)
                    self.live_items.append(item)
                    self._insert_port_row(item, idx)
                    if idx == 0:
                        self._render_port_in_inspector(item)
                    self.open_lbl.config(text=f"🟢 Open: {len(self.live_items)}")
                    self.risk_lbl.config(text=f"⚡ Risk: {compute_risk_score(self.live_items)}")
                    for sev, desc in item.get("findings", []):
                        self.live_findings_count += 1
                        plbl = f"{item['port']}/{item['proto'].upper()}"
                        self.find_tree.insert(
                            "",
                            "end",
                            values=(format_severity_badge(sev), plbl, format_finding_label(desc)),
                            tags=(sev,),
                        )
                    self.find_lbl.config(text=f"⚠️ Host Findings: {self.live_findings_count}")

                elif kind == "host_done":
                    _, rep, os_conf, full_items = msg
                    key = f"{rep['target']} ({rep['ip']})"
                    self.sessions[key] = {
                        "report": rep,
                        "os_conf": os_conf,
                        "full_items": full_items,
                    }
                    self.active_session_key = key
                    self._refresh_session_sidebar()
                    self._render_session(key)
                    self._draw_topology()

                elif kind == "host_error":
                    self.status_var.set(msg[1])

                elif kind == "batch_done":
                    _, count = msg
                    self._set_running_state(False)
                    self.export_all_btn.config(state="normal" if self.sessions else "disabled")
                    self.diff_btn.config(state="normal" if self.sessions else "disabled")
                    self.progress["value"] = 100
                    state_txt = "Stopped early" if self.stop_event.is_set() else "Completed"
                    total_all = len(self.global_tree.get_children())
                    self.status_var.set(f"{state_txt}: Scanned {count} target(s) • {total_all} total finding(s) across all hosts.")

                elif kind == "subnet_done":
                    _, live, arp_map, el = msg
                    self.discovered_lan = list(live)
                    self._set_running_state(False)
                    self.export_all_btn.config(state="normal" if self.sessions else "disabled")
                    self.progress["value"] = 100
                    for ip_f, method, identity in live:
                        mac = arp_map.get(ip_f, "-")
                        vendor = lookup_vendor(mac)
                        self.host_tree.insert("", "end", values=(ip_f, method, mac, vendor, identity))
                    self._draw_topology()
                    self.status_var.set(f"Omni sweep complete: {len(live)} live device(s) discovered in {el:.2f}s.")

        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(80, self._poll_queue)

    def _insert_port_row(self, item, idx: int = 0):
        extra = []
        if item.get("tls"):
            t = item["tls"]
            cn = f" ({t['cn']})" if t.get("cn") else ""
            extra.append(f"🔒 {t['tls_version']}{cn}")
        if item.get("title"):
            extra.append(f"🌐 {item['title']}")

        st = item.get("state", "open").upper()
        st_badge = f"🧱 {st}" if st in ("UNFILTERED", "OPEN|FILTERED") else f"🟢 {st}"

        has_high = any(s in ("CRITICAL", "HIGH") for s, _ in item.get("findings", []))
        if has_high:
            tag = "alert"
        elif st in ("UNFILTERED", "OPEN|FILTERED"):
            tag = "fw"
        elif item["proto"] == "udp":
            tag = "udp"
        else:
            tag = "odd" if idx % 2 else "even"

        self.tree.insert(
            "",
            "end",
            values=(
                f"{item['port']}/{item['proto'].upper()}",
                st_badge,
                item["service"] or "unknown",
                item["product"] or "-",
                " | ".join(extra) or "-",
                item["banner"] or "-",
            ),
            tags=(tag,),
        )

    def _populate_diff_from_maps(self, base_map: dict, cur_map: dict, label_desc: str):
        self.diff_rows_cache.clear()
        for r in self.diff_tree.get_children():
            self.diff_tree.delete(r)

        all_keys = sorted(set(base_map.keys()) | set(cur_map.keys()), key=lambda x: (x[1], x[0]))
        changes = 0
        for port, proto in all_keys:
            plbl = f"{port}/{proto.upper()}"
            if (port, proto) not in base_map:
                cur_p = cur_map[(port, proto)]
                row = ("🚨 NEW PORT", plbl, f"{cur_p['service']} ({cur_p.get('product') or 'no version'})", "NEW")
                self.diff_rows_cache.append(row)
                changes += 1
            elif (port, proto) not in cur_map:
                old_p = base_map[(port, proto)]
                row = ("✅ CLOSED", plbl, f"Was {old_p['service']} ({old_p.get('product') or 'no version'})", "CLOSED")
                self.diff_rows_cache.append(row)
                changes += 1
            else:
                old_p = base_map[(port, proto)]
                cur_p = cur_map[(port, proto)]
                if old_p.get("product") != cur_p.get("product") or old_p.get("service") != cur_p.get("service"):
                    row = (
                        "⚠️ CHANGED",
                        plbl,
                        f"{old_p['service']} [{old_p.get('product') or '-'}]  ->  {cur_p['service']} [{cur_p.get('product') or '-'}]",
                        "CHANGED",
                    )
                    self.diff_rows_cache.append(row)
                    changes += 1
                else:
                    row = ("➖ UNCHANGED", plbl, f"{cur_p['service']} ({cur_p.get('product') or '-'})", "UNCHANGED")
                    self.diff_rows_cache.append(row)

        for st_lbl, plbl, detail, tag in self.diff_rows_cache:
            self.diff_tree.insert("", "end", values=(st_lbl, plbl, detail), tags=(tag,))

        self.notebook.select(5)
        self.diff_summary_lbl.config(text=f"{label_desc} • {changes} change(s) detected", fg=self.yellow if changes else self.green)
        self.status_var.set(f"Baseline diff complete ({label_desc}): {changes} change(s) detected.")

    def compare_baseline(self):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            messagebox.showinfo("Select Host", "Scan or select a host in the sidebar first.")
            return
        path = filedialog.askopenfilename(
            title="Select Baseline JSON Scan Report",
            filetypes=[("JSON Scan Reports", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                base_rep = json.load(f)
        except Exception as exc:
            messagebox.showerror("Load Error", f"Could not read JSON baseline: {exc}")
            return

        cur_rep = self.sessions[self.active_session_key]["report"]
        base_map = {(p["port"], p["proto"]): p for p in base_rep.get("ports", [])}
        cur_map = {(p["port"], p["proto"]): p for p in cur_rep.get("ports", [])}
        self._populate_diff_from_maps(base_map, cur_map, f"{cur_rep['target']} vs {os.path.basename(path)}")

    def compare_two_sessions(self):
        if len(self.sessions) < 2:
            messagebox.showinfo("Need Two Hosts", "Scan at least two hosts in the current session to compare them side by side.")
            return
        keys = list(self.sessions.keys())
        cur_key = self.active_session_key if self.active_session_key in keys else keys[-1]
        other_key = next(k for k in keys if k != cur_key)

        base_rep = self.sessions[other_key]["report"]
        cur_rep = self.sessions[cur_key]["report"]
        base_map = {(p["port"], p["proto"]): p for p in base_rep.get("ports", [])}
        cur_map = {(p["port"], p["proto"]): p for p in cur_rep.get("ports", [])}
        self._populate_diff_from_maps(base_map, cur_map, f"{cur_rep['target']} vs {base_rep['target']}")

    def export_report(self, fmt: str):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            return
        rep = self.sessions[self.active_session_key]["report"]
        ip_slug = rep["ip"].replace(".", "_").replace(":", "_")
        default_name = f"scan_{ip_slug}_{rep['mode']}.{fmt}"
        path = filedialog.asksaveasfilename(
            defaultextension=f".{fmt}",
            initialfile=default_name,
            filetypes=[(f"{fmt.upper()} Files", f"*.{fmt}"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            if fmt == "json":
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(rep, f, indent=2)
            else:
                export_html(path, [rep], title=f"DeepPyMap Report - {rep['target']} ({rep['ip']})")
            self.status_var.set(f"Report saved to {path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))

    def export_all_html(self):
        if not self.sessions:
            return
        all_reps = [s["report"] for s in self.sessions.values()]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialfile=f"deeppymap_consolidated_{stamp}.html",
            filetypes=[("HTML Files", "*.html"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            export_html(path, all_reps, title="DeepPyMap Consolidated Multi-Host Security Report")
            self.status_var.set(f"Consolidated report ({len(all_reps)} hosts) saved to {path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    app = DeepPyMapGUI(root)
    root.mainloop()
