"""
Unit Tests — NetGuard Detection Engine
=======================================
Tests each detection rule using mock Scapy packets.

Run:
    pip install pytest
    pytest tests/ -v
"""

import pytest
from unittest.mock import MagicMock
from scapy.all import IP, TCP, ARP, ICMP

# Adjust sys.path so pytest can find src/ from repo root
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.detector import DetectionEngine, PORT_SCAN_THRESHOLD, SYN_FLOOD_THRESHOLD


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def engine():
    """Return a DetectionEngine wired to a MagicMock logger."""
    return DetectionEngine(logger=MagicMock())


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_tcp(src="10.0.0.1", dst="192.168.1.1", dport=80, flags="S"):
    return IP(src=src, dst=dst) / TCP(dport=dport, flags=flags)


def make_arp_reply(src_ip: str, src_mac: str):
    return ARP(op=2, psrc=src_ip, hwsrc=src_mac, pdst="192.168.1.100")


def make_icmp(src: str, dst: str):
    return IP(src=src, dst=dst) / ICMP()


# ── Port Scan Tests ───────────────────────────────────────────────────────────

class TestPortScan:

    def test_port_scan_triggers_alert(self, engine):
        """Hitting PORT_SCAN_THRESHOLD+1 unique ports should fire an alert."""
        for port in range(1, PORT_SCAN_THRESHOLD + 2):
            engine.analyze(make_tcp(dport=port))

        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "PORT_SCAN"
        ]
        assert len(calls) >= 1, "Expected PORT_SCAN alert"

    def test_single_port_no_alert(self, engine):
        """A single connection to one port must NOT trigger a scan alert."""
        engine.analyze(make_tcp(dport=443))
        engine.logger.alert.assert_not_called()

    def test_alert_severity_is_high(self, engine):
        """Port scan alerts should have severity HIGH."""
        for port in range(1, PORT_SCAN_THRESHOLD + 2):
            engine.analyze(make_tcp(dport=port))
        for call in engine.logger.alert.call_args_list:
            if call.kwargs.get("attack_type") == "PORT_SCAN":
                assert call.kwargs["severity"] == "HIGH"


# ── SYN Flood Tests ───────────────────────────────────────────────────────────

class TestSynFlood:

    def test_syn_flood_triggers_critical_alert(self, engine):
        """Sending > SYN_FLOOD_THRESHOLD SYNs rapidly should fire CRITICAL alert."""
        for _ in range(SYN_FLOOD_THRESHOLD + 10):
            engine.analyze(make_tcp(flags="S"))

        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "SYN_FLOOD"
        ]
        assert len(calls) >= 1, "Expected SYN_FLOOD alert"
        assert calls[0].kwargs["severity"] == "CRITICAL"

    def test_normal_syn_no_alert(self, engine):
        """A handful of SYN packets (normal browsing) must NOT trigger an alert."""
        for _ in range(5):
            engine.analyze(make_tcp(dport=443, flags="S"))
        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "SYN_FLOOD"
        ]
        assert len(calls) == 0


# ── ARP Spoof Tests ───────────────────────────────────────────────────────────

class TestArpSpoof:

    def test_arp_spoof_detected_on_mac_change(self, engine):
        """Changing MAC for an existing IP must fire ARP_SPOOF alert."""
        ip = "192.168.1.1"
        engine.analyze(make_arp_reply(ip, "aa:bb:cc:dd:ee:ff"))
        engine.analyze(make_arp_reply(ip, "11:22:33:44:55:66"))  # different MAC

        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "ARP_SPOOF"
        ]
        assert len(calls) >= 1, "Expected ARP_SPOOF alert"

    def test_no_alert_for_consistent_arp(self, engine):
        """Same IP→MAC seen twice should NOT trigger an alert."""
        ip, mac = "192.168.1.1", "aa:bb:cc:dd:ee:ff"
        engine.analyze(make_arp_reply(ip, mac))
        engine.analyze(make_arp_reply(ip, mac))
        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "ARP_SPOOF"
        ]
        assert len(calls) == 0


# ── ICMP Sweep Tests ──────────────────────────────────────────────────────────

class TestIcmpSweep:

    def test_icmp_sweep_detected(self, engine):
        """Pinging 15 unique hosts should fire ICMP_SWEEP alert."""
        for i in range(1, 16):
            engine.analyze(make_icmp(src="10.0.0.1", dst=f"192.168.1.{i}"))

        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "ICMP_SWEEP"
        ]
        assert len(calls) >= 1, "Expected ICMP_SWEEP alert"

    def test_single_ping_no_alert(self, engine):
        """A single ICMP ping must NOT trigger a sweep alert."""
        engine.analyze(make_icmp(src="10.0.0.1", dst="192.168.1.1"))
        calls = [
            c for c in engine.logger.alert.call_args_list
            if c.kwargs.get("attack_type") == "ICMP_SWEEP"
        ]
        assert len(calls) == 0
