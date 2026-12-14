<img width="1920" height="1080" alt="Screenshot From 2026-12-14 13-10-08" src="https://github.com/user-attachments/assets/5f6ed51f-2d3b-4898-ae2a-8c5fe6d675a6" />


# DeepPyMap — Cross-Platform Python Network Scanner & Security Triage GUI

![Build & Test](https://github.com/ronito741/DeepPyMap/actions/workflows/build-and-release.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)

**DeepPyMap** is a zero-dependency Python/Tkinter network reconnaissance, port scanning, service fingerprinting, and vulnerability triage suite built using Python standard-library sockets and raw TCP packet crafting. Designed for security analysts, home-lab auditing, and portable USB incident-response toolkits.

---

## Key Features

- **15 Scan Modes & Nmap Flag Compatibility:**
  - Quick triage, top-ports, and full 65,535-port TCP sweeps
  - Raw TCP stealth and firewall mapping probes: SYN (`-sS`), FIN (`-sF`), NULL (`-sN`), Xmas (`-sX`), and ACK (`-sA`)
  - UDP service discovery (`-sU`) and custom Nmap CLI flag translation (e.g., `-sS -sV -T4 -p 22,80,443 --script vuln`)
- **6-Tab Interactive Analysis Workspace:**
  1. **Open Ports:** Live filterable and sortable service table with banner and OS fingerprinting
  2. **Host Findings:** Per-host security findings ranked by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)
  3. **All Findings (Global):** Consolidated multi-host vulnerability triage with actionable remediation guidance
  4. **Subnet Hosts:** LAN discovery via ARP/ICMP/TCP sweep with MAC vendor identification
  5. **Topology Map:** Visual host-and-port network diagram
  6. **Baseline Diff:** Compare two scan sessions side-by-side to spot newly opened or closed ports
- **Automated Service & TLS Auditing:**
  - HTTP/HTTPS header, title, and sensitive path inspection
  - TLS certificate validity, issuer, protocol version, and cipher strength auditing
  - Standalone HTML report export with severity badges and remediation notes
- **Portable Windows `.exe` & USB Ready:**
  - Single-file `DeepPyMap.exe` builds automatically via GitHub Actions for zero-install execution on Windows or USB flash drives.

---

## Quick Start

### Linux (Kali / Debian / Ubuntu)
```bash
git clone [https://github.com/ronito741/DeepPyMap.git](https://github.com/ronito741/DeepPyMap.git)
cd DeepPyMap
sudo python3 nmapScan1.py
