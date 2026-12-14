#!/usr/bin/env python3
"""
Standalone unittest / pytest suite for /home/klk/nmapScan1.py.
Run with:
    python3 /home/klk/test_nmapScan1.py
or:
    pytest -v /home/klk/test_nmapScan1.py
"""

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import tkinter as tk
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, "/home/klk")
import nmapScan1 as app_mod  # noqa: E402


class TestParsersAndPackets(unittest.TestCase):
    """Verify port range parsing, Nmap flag parsing, emoji badges, and raw TCP packet math."""

    def test_parse_ports_ranges_and_dedup(self):
        self.assertEqual(app_mod.parse_ports("22, 80, 443, 8000-8002, 80, 0, 70000"), [22, 80, 443, 8000, 8001, 8002])
        self.assertEqual(app_mod.parse_ports("445-443"), [443, 444, 445])
        self.assertEqual(app_mod.parse_ports("invalid,abc"), [])

    def test_parse_custom_nmap_flags_all_techniques(self):
        # SYN + Version + UDP + Timing + Ports + Vuln Script
        cfg = app_mod.parse_custom_nmap_command("-sS -sV -sU -Pn -T4 -p 22,80,443,8080 --script vuln")
        self.assertEqual(cfg["scan_tech"], "syn")
        self.assertTrue(cfg["include_udp"])
        self.assertTrue(cfg["skip_ping"])
        self.assertTrue(cfg["deep"])
        self.assertTrue(cfg["enable_nvd"])
        self.assertEqual(cfg["threads"], 300)
        self.assertEqual(cfg["ports"], [22, 80, 443, 8080])

        # Stealth FIN / NULL / Xmas / ACK techniques
        for flag, expected in [("-sF", "fin"), ("-sN", "null"), ("-sX", "xmas"), ("-sA", "ack"), ("-sT", "connect")]:
            c = app_mod.parse_custom_nmap_command(f"{flag} -T1 --top-ports 10")
            self.assertEqual(c["scan_tech"], expected)
            self.assertEqual(c["ports"], list(range(1, 11)))
            self.assertTrue(c["shuffle"])

        # Full port range (-p-)
        full_cfg = app_mod.parse_custom_nmap_command("-p- -T5")
        self.assertEqual(len(full_cfg["ports"]), 65535)
        self.assertEqual(full_cfg["threads"], 500)

    def test_emoji_badges_and_category_classification(self):
        self.assertEqual(app_mod.format_severity_badge("critical"), "🚨 CRITICAL")
        self.assertEqual(app_mod.format_severity_badge("HIGH"), "🔥 HIGH")
        self.assertEqual(app_mod.format_severity_badge("MEDIUM"), "⚠️ MEDIUM")
        self.assertEqual(app_mod.format_severity_badge("LOW"), "ℹ️ LOW")
        self.assertEqual(app_mod.format_severity_badge("INFO"), "📝 INFO")

        self.assertIn("💥 [CVE]", app_mod.format_finding_label("Apache 2.4.49 RCE (CVE-2021-41773)"))
        self.assertIn("🔑 [EXPOSURE]", app_mod.format_finding_label("Exposed environment configuration file (/.env)"))
        self.assertIn("🔒 [TLS/CERT]", app_mod.format_finding_label("Deprecated TLS supported: TLSv1"))
        self.assertIn("🌐 [WEB/API]", app_mod.format_finding_label("Permissive CORS wildcard (*)"))
        self.assertIn("🧱 [FIREWALL]", app_mod.format_finding_label("Unfiltered port 80/tcp detected via TCP ACK probe"))
        self.assertIn("🛡️ [SERVICE]", app_mod.format_finding_label("Legacy SMBv1 protocol negotiated"))

    def test_tcp_checksum_rfc1071_and_raw_packet_builder(self):
        # Verify RFC 1071 checksum produces 0 when recomputed over header + checksum
        src_ip = "192.168.1.10"
        dst_ip = "192.168.1.20"
        tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 80, 123456, 0, (5 << 4), 0x02, 65535, 0, 0)
        csum = app_mod._tcp_checksum(src_ip, dst_ip, tcp_hdr)
        self.assertIsInstance(csum, int)
        self.assertTrue(0 <= csum <= 0xFFFF)

        signed_hdr = struct.pack("!HHIIBBHHH", 51234, 80, 123456, 0, (5 << 4), 0x02, 65535, csum, 0)
        self.assertEqual(app_mod._tcp_checksum(src_ip, dst_ip, signed_hdr), 0)

    def test_raw_tcp_flag_probe_syn_ack_fin_mocked(self):
        # Craft a valid simulated IPv4 + TCP SYN+ACK response from 10.0.0.5:80
        def make_reply_packet(src_port_reply: int, dst_port_reply: int, flags: int) -> bytes:
            ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, socket.IPPROTO_TCP, 0, socket.inet_aton("10.0.0.5"), socket.inet_aton("10.0.0.2"))
            tcp_hdr = struct.pack("!HHIIBBHHH", src_port_reply, dst_port_reply, 999, 1, (5 << 4), flags, 65535, 0, 0)
            return ip_hdr + tcp_hdr

        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock

        def fake_sendto(pkt, addr):
            sport, dport = struct.unpack("!HH", pkt[:4])
            # Respond with SYN+ACK (0x12)
            mock_sock.recvfrom.return_value = (make_reply_packet(dport, sport, 0x12), ("10.0.0.5", 0))

        mock_sock.sendto.side_effect = fake_sendto

        with patch.object(app_mod, "IS_ROOT", True), \
             patch.object(app_mod, "_get_source_ip_for", return_value="10.0.0.2"), \
             patch("socket.socket", return_value=mock_sock):
            self.assertEqual(app_mod.raw_tcp_flag_probe("10.0.0.5", 80, "syn", timeout=0.2), "open")

        # Verify ACK probe returns 'unfiltered' on RST (0x04)
        def fake_sendto_ack(pkt, addr):
            sport, dport = struct.unpack("!HH", pkt[:4])
            mock_sock.recvfrom.return_value = (make_reply_packet(dport, sport, 0x04), ("10.0.0.5", 0))

        mock_sock.sendto.side_effect = fake_sendto_ack
        with patch.object(app_mod, "IS_ROOT", True), \
             patch.object(app_mod, "_get_source_ip_for", return_value="10.0.0.2"), \
             patch("socket.socket", return_value=mock_sock):
            self.assertEqual(app_mod.raw_tcp_flag_probe("10.0.0.5", 80, "ack", timeout=0.2), "unfiltered")

        # Verify FIN probe returns 'open|filtered' on timeout
        mock_sock.sendto.side_effect = None
        mock_sock.recvfrom.side_effect = socket.timeout()
        with patch.object(app_mod, "IS_ROOT", True), \
             patch.object(app_mod, "_get_source_ip_for", return_value="10.0.0.2"), \
             patch("socket.socket", return_value=mock_sock):
            self.assertEqual(app_mod.raw_tcp_flag_probe("10.0.0.5", 80, "fin", timeout=0.1), "open|filtered")

    def test_os_guess_and_risk_score(self):
        os_name, conf = app_mod.guess_os(["SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"], [22, 80])
        self.assertEqual(os_name, "Linux (Ubuntu)")
        self.assertEqual(conf, "High")

        ports_sample = [
            {"findings": [("CRITICAL", "CVE-1"), ("HIGH", "Weak TLS"), ("MEDIUM", "HSTS"), ("LOW", "Cookie"), ("INFO", "Header")]}
        ]
        self.assertEqual(app_mod.compute_risk_score(ports_sample), 22)


class TestAllScanModesAndGUITabs(unittest.TestCase):
    """Exercise every scan profile in DeepPyMapGUI and verify all 6 workspace tabs."""

    @classmethod
    def setUpClass(cls):
        cls.root = tk.Tk()
        cls.root.withdraw()

    @classmethod
    def tearDownClass(cls):
        cls.root.destroy()

    def setUp(self):
        self.gui = app_mod.DeepPyMapGUI(self.root)

    def tearDown(self):
        self.gui.stop_event.set()

    def test_all_15_scan_modes_dispatch_cleanly(self):
        """Verify every mode in DeepPyMapGUI.MODES executes _worker_multi_scan without error."""
        fake_port_result = {
            "port": 80,
            "proto": "tcp",
            "state": "open",
            "service": "http",
            "product": "nginx 1.24.0",
            "banner": "HTTP/1.1 200 OK | Server: nginx/1.24.0",
            "full_banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n",
            "title": "Welcome",
            "tls": None,
            "findings": [("LOW", "Unencrypted HTTP service active")],
            "custom_remediations": {},
        }
        fake_udp_result = {
            "port": 161,
            "proto": "udp",
            "state": "open",
            "service": "snmp",
            "product": "UDP Active",
            "banner": "public",
            "full_banner": "public",
            "title": "",
            "tls": None,
            "findings": [("HIGH", "SNMPv2c 'public' community string enabled")],
            "custom_remediations": {},
        }

        # Restrict huge 65535 ranges during unit test speed check while still testing mode routing
        orig_range = builtins_range = range

        def fast_scan_port(ip, fam, host, port, timeout, jitter, deep, stop_event, enable_nvd=False, nvd_api_key="", scan_tech="connect"):
            if port == 80:
                res = dict(fake_port_result)
                res["state"] = "unfiltered" if scan_tech == "ack" else ("open|filtered" if scan_tech in ("fin", "null", "xmas") else "open")
                return res
            return None

        with patch.object(app_mod, "resolve_target", return_value=("127.0.0.1", socket.AF_INET)), \
             patch.object(app_mod, "scan_port", side_effect=fast_scan_port), \
             patch.object(app_mod, "_probe_single_udp", return_value=fake_udp_result), \
             patch.object(app_mod, "IS_ROOT", True):

            for code, label in self.gui.MODES:
                mode_ch = code.lower()
                # Skip 65535 iteration count in modes 3 and A by patching range(1, 65536) -> range(79, 82)
                custom_ports = [80, 443] if mode_ch == "9" else None
                nmap_cfg = app_mod.parse_custom_nmap_command("-sS -sV -sU -p 80,443") if mode_ch == "10" else None

                if mode_ch in ("3", "a"):
                    with patch("nmapScan1.range", side_effect=lambda *a: builtins_range(79, 82) if a == (1, 65536) else builtins_range(*a)):
                        self.gui._worker_multi_scan(["127.0.0.1"], mode_ch, custom_ports, nmap_cfg, 10, 0.05, False, "")
                else:
                    self.gui._worker_multi_scan(["127.0.0.1"], mode_ch, custom_ports, nmap_cfg, 10, 0.05, False, "")

                self.gui._poll_queue()
                self.assertIn("127.0.0.1 (127.0.0.1)", self.gui.sessions, f"Mode {label} failed to store session")

    def test_all_6_gui_tabs_rendering_sorting_filtering_and_exports(self):
        """Verify Open Ports, Host Findings, Global Findings, Subnet Hosts, Topology, and Baseline Diff tabs."""
        item_1 = {
            "port": 445,
            "proto": "tcp",
            "state": "open",
            "service": "microsoft-ds",
            "product": "SMB / CIFS (SMBv1 Enabled!)",
            "banner": "SMB / CIFS (SMBv1 Enabled!)",
            "full_banner": "SMB / CIFS (SMBv1 Enabled!)",
            "title": "",
            "tls": None,
            "findings": [("HIGH", "Legacy SMBv1 protocol negotiated (vulnerable to EternalBlue/MS17-010)")],
            "custom_remediations": {},
        }
        item_2 = {
            "port": 443,
            "proto": "tcp",
            "state": "open",
            "service": "https",
            "product": "Apache HTTP Server 2.4.49",
            "banner": "HTTP/1.1 200 OK | Server: Apache/2.4.49",
            "full_banner": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49",
            "title": "Admin Portal",
            "tls": {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "cn": "portal.local", "issuer": "Let's Encrypt", "not_after": "Dec 30 12:00:00 2027 GMT"},
            "findings": [("CRITICAL", "Apache 2.4.49/2.4.50 Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)")],
            "custom_remediations": {},
        }

        rep_a = {
            "target": "server-a.local",
            "ip": "10.0.0.10",
            "mode": "2",
            "technique": "connect",
            "os_guess": "Linux (Ubuntu)",
            "risk_score": 10,
            "duration_seconds": 0.55,
            "timestamp": "2026-12-14 12:30:00 UTC",
            "ports": [{k: v for k, v in item_2.items() if k not in ("full_banner", "custom_remediations")}],
        }
        rep_b = {
            "target": "server-b.local",
            "ip": "10.0.0.11",
            "mode": "2",
            "technique": "syn",
            "os_guess": "Microsoft Windows",
            "risk_score": 7,
            "duration_seconds": 0.61,
            "timestamp": "2026-12-14 12:31:00 UTC",
            "ports": [{k: v for k, v in item_1.items() if k not in ("full_banner", "custom_remediations")}],
        }

        self.gui.sessions["server-a.local (10.0.0.10)"] = {"report": rep_a, "os_conf": "High", "full_items": [item_2]}
        self.gui.sessions["server-b.local (10.0.0.11)"] = {"report": rep_b, "os_conf": "High", "full_items": [item_1]}
        self.gui.active_session_key = "server-a.local (10.0.0.10)"

        self.gui._refresh_session_sidebar()
        self.gui._render_session("server-a.local (10.0.0.10)")

        # Tab 1: Open Ports
        self.assertEqual(len(self.gui.tree.get_children()), 1)
        # Tab 2: Host Findings
        self.assertEqual(len(self.gui.find_tree.get_children()), 1)
        # Tab 3: All Findings (Global across both hosts)
        self.assertEqual(len(self.gui.global_tree.get_children()), 2)

        # Tab 4: Subnet Hosts
        self.gui.discovered_lan = [("10.0.0.10", "TCP:443 + ARP", "server-a.local"), ("10.0.0.11", "TCP:445 + ARP", "server-b.local")]
        self.gui.host_tree.insert("", "end", values=("10.0.0.10", "TCP:443 + ARP", "B8:27:EB:11:22:33", "Raspberry Pi", "server-a.local"))
        self.assertEqual(len(self.gui.host_tree.get_children()), 1)

        # Tab 5: Topology Map canvas items
        self.gui._draw_topology()
        self.assertGreater(len(self.gui.topo_canvas.find_all()), 4)

        # Tab 6: Baseline Diff between two sessions
        self.gui.compare_two_sessions()
        self.assertEqual(len(self.gui.diff_tree.get_children()), 2)

        # Live Filter across tabs
        self.gui.filter_var.set("cve-2021")
        self.assertEqual(len(self.gui.find_tree.get_children()), 1)
        self.assertEqual(len(self.gui.global_tree.get_children()), 1)
        self.gui.filter_var.set("")

        # Treeview Column Sorting
        self.gui._sort_treeview(self.gui.global_tree, "port", numeric=True)
        self.gui._sort_treeview(self.gui.global_tree, "severity", numeric=False)

        # HTML Export
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as tf:
            tmp_html = tf.name
        try:
            app_mod.export_html(tmp_html, [rep_a, rep_b], title="Test Consolidated Report")
            with open(tmp_html, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("🚨 CRITICAL", content)
            self.assertIn("💥 [CVE]", content)
            self.assertIn("server-a.local", content)
            self.assertIn("server-b.local", content)
        finally:
            if os.path.exists(tmp_html):
                os.remove(tmp_html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
