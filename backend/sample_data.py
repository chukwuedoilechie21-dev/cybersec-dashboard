"""Generates a SYNTHETIC packet capture with normal traffic plus a few simulated attacks.

All addresses come from ranges reserved for documentation (RFC 5737) or private networks, so no real
hosts are involved. The traffic is fake and exists only to demonstrate and test the detectors.
"""
import random

from scapy.all import ICMP, IP, TCP, UDP, Raw, wrpcap

SERVER = "192.168.1.10"
GATEWAY = "192.168.1.1"


def _pkt(t, layer, payload_len=0):
    pkt = layer if not payload_len else layer / Raw(b"x" * payload_len)
    pkt.time = t
    return pkt


def build_packets(seed=7):
    rng = random.Random(seed)
    packets = []
    clients = [f"192.168.1.{n}" for n in range(20, 30)]

    # Normal traffic over 5 minutes: web browsing, DNS, a little ping.
    for _ in range(1500):
        t = 1_700_000_000 + rng.uniform(0, 300)
        client = rng.choice(clients)
        kind = rng.random()
        if kind < 0.6:
            packets.append(_pkt(t, IP(src=client, dst="93.184.216.34") / TCP(sport=rng.randint(40000, 60000), dport=443, flags="PA"), rng.randint(100, 1200)))
        elif kind < 0.9:
            packets.append(_pkt(t, IP(src=client, dst="8.8.8.8") / UDP(sport=rng.randint(40000, 60000), dport=53), 40))
        else:
            packets.append(_pkt(t, IP(src=client, dst=GATEWAY) / ICMP()))

    # Simulated port scan: 203.0.113.50 sends SYNs to ports 1-600 of the server, about 50 per second.
    for i, port in enumerate(range(1, 601)):
        packets.append(_pkt(1_700_000_060 + i / 50, IP(src="203.0.113.50", dst=SERVER) / TCP(sport=44444, dport=port, flags="S")))

    # Simulated SYN flood: 300 SYNs per second for 5 seconds from many spoofed sources to port 80.
    for second in range(5):
        for i in range(300):
            src = f"198.51.100.{rng.randint(1, 254)}"
            packets.append(_pkt(1_700_000_150 + second + i / 300, IP(src=src, dst=SERVER) / TCP(sport=rng.randint(1024, 65000), dport=80, flags="S")))

    # Simulated data exfiltration: one internal host sends about 8 MB to an external address.
    for i in range(5500):
        packets.append(_pkt(1_700_000_200 + i / 100, IP(src="192.168.1.23", dst="198.51.100.99") / TCP(sport=51000, dport=8443, flags="PA"), 1440))

    # Simulated Telnet session (unencrypted).
    for i in range(40):
        packets.append(_pkt(1_700_000_100 + i, IP(src="192.168.1.40", dst=GATEWAY) / TCP(sport=52000, dport=23, flags="PA"), 20))

    return packets


def write_sample(path):
    wrpcap(path, build_packets())
