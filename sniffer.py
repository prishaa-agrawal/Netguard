"""
Packet Capture Layer
Sniffs live packets using Scapy and feeds them to the detection engine.
"""

from scapy.all import sniff, conf


class PacketSniffer:
    def __init__(self, interface: str, engine):
        self.interface = interface
        self.engine = engine
        self.packet_count = 0

    def _process_packet(self, packet):
        self.packet_count += 1
        if self.packet_count % 100 == 0:
            print(f"[+] Packets captured: {self.packet_count}")
        self.engine.analyze(packet)

    def start(self):
        """Start sniffing on the configured interface."""
        conf.verb = 0
        sniff(
            iface=self.interface,
            prn=self._process_packet,
            store=False
        )
