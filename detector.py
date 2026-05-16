"""
Detection Engine
Rule-based detection for common network attacks.
Detects: Port Scans, SYN Floods, ARP Spoofing, DNS Tunneling, ICMP Sweeps.
"""

import time
from collections import defaultdict
from scapy.all import IP, TCP, UDP, ARP, ICMP, DNS

# --- Thresholds (tunable) ---
PORT_SCAN_THRESHOLD = 20        # unique ports per src IP in window
SYN_FLOOD_THRESHOLD = 200       # SYN packets per second per src IP
DNS_QUERY_LEN_THRESHOLD = 50    # suspicious DNS query character length
ICMP_SWEEP_THRESHOLD = 10       # unique destination IPs pinged


class DetectionEngine:
    def __init__(self, logger):
        self.logger = logger

        # State trackers
        self.port_scan_tracker = defaultdict(set)    # src_ip -> {ports}
        self.syn_flood_tracker = defaultdict(list)   # src_ip -> [timestamps]
        self.arp_table = {}                          # ip -> mac
        self.icmp_sweep_tracker = defaultdict(set)   # src_ip -> {dst_ips}
        self.dns_tracker = defaultdict(int)          # src_ip -> query count

    def analyze(self, packet):
        """Route packet to relevant detectors."""
        if packet.haslayer(ARP):
            self._detect_arp_spoof(packet)
        if packet.haslayer(IP):
            if packet.haslayer(TCP):
                self._detect_port_scan(packet)
                self._detect_syn_flood(packet)
            if packet.haslayer(ICMP):
                self._detect_icmp_sweep(packet)
            if packet.haslayer(DNS):
                self._detect_dns_tunneling(packet)

    # ── PORT SCAN ──────────────────────────────────────────────────────────
    def _detect_port_scan(self, packet):
        src = packet[IP].src
        dst_port = packet[TCP].dport
        self.port_scan_tracker[src].add(dst_port)

        if len(self.port_scan_tracker[src]) > PORT_SCAN_THRESHOLD:
            self.logger.alert(
                attack_type="PORT_SCAN",
                src_ip=src,
                severity="HIGH",
                detail=f"Scanned {len(self.port_scan_tracker[src])} unique ports"
            )
            self.port_scan_tracker[src].clear()  # reset after alert

    # ── SYN FLOOD ──────────────────────────────────────────────────────────
    def _detect_syn_flood(self, packet):
        if packet[TCP].flags == "S":  # SYN only
            src = packet[IP].src
            now = time.time()
            self.syn_flood_tracker[src].append(now)

            # Keep only timestamps within the last 1 second
            self.syn_flood_tracker[src] = [
                t for t in self.syn_flood_tracker[src] if now - t < 1
            ]

            if len(self.syn_flood_tracker[src]) > SYN_FLOOD_THRESHOLD:
                self.logger.alert(
                    attack_type="SYN_FLOOD",
                    src_ip=src,
                    severity="CRITICAL",
                    detail=f"SYN rate: {len(self.syn_flood_tracker[src])}/sec"
                )
                self.syn_flood_tracker[src].clear()

    # ── ARP SPOOFING ───────────────────────────────────────────────────────
    def _detect_arp_spoof(self, packet):
        if packet[ARP].op == 2:  # ARP reply (gratuitous or response)
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc

            if src_ip in self.arp_table:
                if self.arp_table[src_ip] != src_mac:
                    self.logger.alert(
                        attack_type="ARP_SPOOF",
                        src_ip=src_ip,
                        severity="HIGH",
                        detail=f"MAC changed: {self.arp_table[src_ip]} -> {src_mac}"
                    )
            self.arp_table[src_ip] = src_mac

    # ── ICMP SWEEP ─────────────────────────────────────────────────────────
    def _detect_icmp_sweep(self, packet):
        src = packet[IP].src
        dst = packet[IP].dst
        self.icmp_sweep_tracker[src].add(dst)

        if len(self.icmp_sweep_tracker[src]) > ICMP_SWEEP_THRESHOLD:
            self.logger.alert(
                attack_type="ICMP_SWEEP",
                src_ip=src,
                severity="MEDIUM",
                detail=f"Pinged {len(self.icmp_sweep_tracker[src])} unique hosts"
            )
            self.icmp_sweep_tracker[src].clear()

    # ── DNS TUNNELING ──────────────────────────────────────────────────────
    def _detect_dns_tunneling(self, packet):
        src = packet[IP].src
        if packet[DNS].qr == 0:  # DNS query (not response)
            query = str(packet[DNS].qd.qname) if packet[DNS].qd else ""
            self.dns_tracker[src] += 1

            if len(query) > DNS_QUERY_LEN_THRESHOLD:
                self.logger.alert(
                    attack_type="DNS_TUNNELING",
                    src_ip=src,
                    severity="MEDIUM",
                    detail=f"Long DNS query ({len(query)} chars): {query[:60]}..."
                )
