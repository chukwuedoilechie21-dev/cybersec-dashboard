"""Reads a .pcap / .pcapng capture file with Scapy and converts it into packet records."""
from scapy.all import ICMP, IP, TCP, UDP, PcapReader


def read_capture(path):
    """Returns (records, skipped). Non-IPv4 packets (ARP, IPv6, ...) are counted as skipped."""
    records, skipped = [], 0
    with PcapReader(path) as reader:
        for pkt in reader:
            if IP not in pkt:
                skipped += 1
                continue
            ip = pkt[IP]
            record = {"t": float(pkt.time), "src": ip.src, "dst": ip.dst, "proto": "OTHER",
                      "sport": None, "dport": None, "length": int(ip.len), "flags": None}
            if TCP in pkt:
                record.update(proto="TCP", sport=int(pkt[TCP].sport), dport=int(pkt[TCP].dport), flags=int(pkt[TCP].flags))
            elif UDP in pkt:
                record.update(proto="UDP", sport=int(pkt[UDP].sport), dport=int(pkt[UDP].dport))
            elif ICMP in pkt:
                record.update(proto="ICMP")
            records.append(record)
    return records, skipped
