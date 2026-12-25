"""Detection rules. Each detector takes a list of packet records and returns a list of alerts.

A packet record is a plain dict, so these functions can be tested without Scapy or a capture file:
    {"t": float seconds, "src": str, "dst": str, "proto": "TCP"|"UDP"|"ICMP"|"OTHER",
     "sport": int|None, "dport": int|None, "length": int, "flags": int|None}
"""
import ipaddress
from collections import Counter, defaultdict

SYN, ACK = 0x02, 0x10

# Thresholds (kept in one place so they are easy to tune and explain).
SCAN_WINDOW_SECONDS = 10
SCAN_MIN_PORTS = 15            # distinct ports from one source to one target within the window
SYN_FLOOD_PER_SECOND = 200     # SYN-only packets per second to one destination port
EXFIL_BYTES = 5_000_000        # bytes from a private address to a public address
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet"}


def _is_syn_only(p):
    return p["proto"] == "TCP" and p["flags"] is not None and (p["flags"] & SYN) and not (p["flags"] & ACK)


# "Internal" means a normal private network address (RFC 1918), loopback, or link-local.
# Python's ip.is_private is not used because it also treats documentation ranges as private.
INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def _is_private(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in INTERNAL_NETWORKS)


def detect_port_scans(packets):
    """One source probing many different ports on one target in a short time (e.g. an Nmap SYN scan)."""
    by_pair = defaultdict(list)
    for p in packets:
        if _is_syn_only(p) and p["dport"] is not None:
            by_pair[(p["src"], p["dst"])].append((p["t"], p["dport"]))

    alerts = []
    for (src, dst), events in by_pair.items():
        events.sort()
        window = Counter()
        left = 0
        best_ports, best_start, best_end = 0, None, None
        for right, (t, port) in enumerate(events):
            window[port] += 1
            while t - events[left][0] > SCAN_WINDOW_SECONDS:
                old_port = events[left][1]
                window[old_port] -= 1
                if window[old_port] == 0:
                    del window[old_port]
                left += 1
            if len(window) > best_ports:
                best_ports, best_start, best_end = len(window), events[left][0], t
        if best_ports >= SCAN_MIN_PORTS:
            alerts.append({
                "type": "Port scan", "severity": "high", "time": best_start,
                "source": src, "target": dst,
                "detail": f"{best_ports} different ports probed within {SCAN_WINDOW_SECONDS}s",
            })
    return alerts


def detect_syn_flood(packets):
    """Very many SYN-only packets per second aimed at a single destination port."""
    buckets = Counter()
    sources = defaultdict(set)
    for p in packets:
        if _is_syn_only(p) and p["dport"] is not None:
            key = (p["dst"], p["dport"], int(p["t"]))
            buckets[key] += 1
            sources[key].add(p["src"])

    worst = {}
    for (dst, dport, second), count in buckets.items():
        if count >= SYN_FLOOD_PER_SECOND and count > worst.get((dst, dport), (0, 0, 0))[0]:
            worst[(dst, dport)] = (count, second, len(sources[(dst, dport, second)]))

    return [{
        "type": "SYN flood", "severity": "high", "time": float(second),
        "source": f"{n_src} source address(es)", "target": f"{dst}:{dport}",
        "detail": f"{count} SYN-only packets (no ACK) in one second to a single port",
    } for (dst, dport), (count, second, n_src) in worst.items()]


def detect_large_outbound_transfer(packets):
    """A lot of data leaving a private address for a public one (possible data exfiltration)."""
    totals = Counter()
    first_seen = {}
    for p in packets:
        if _is_private(p["src"]) and not _is_private(p["dst"]):
            key = (p["src"], p["dst"])
            totals[key] += p["length"]
            first_seen.setdefault(key, p["t"])
    return [{
        "type": "Large outbound transfer", "severity": "medium", "time": first_seen[(src, dst)],
        "source": src, "target": dst,
        "detail": f"{total / 1_000_000:.1f} MB sent to an external address",
    } for (src, dst), total in totals.items() if total >= EXFIL_BYTES]


def detect_cleartext_protocols(packets):
    """Traffic to services that send data (including passwords) unencrypted."""
    counts = Counter()
    first_seen = {}
    for p in packets:
        if p["proto"] == "TCP" and p["dport"] in CLEARTEXT_PORTS and not _is_syn_only(p):
            key = (p["src"], p["dst"], p["dport"])
            counts[key] += 1
            first_seen.setdefault(key, p["t"])
    return [{
        "type": "Cleartext protocol", "severity": "low", "time": first_seen[key],
        "source": key[0], "target": f"{key[1]}:{key[2]}",
        "detail": f"{CLEARTEXT_PORTS[key[2]]} traffic ({n} packets) is not encrypted",
    } for key, n in counts.items()]


DETECTORS = [detect_port_scans, detect_syn_flood, detect_large_outbound_transfer, detect_cleartext_protocols]
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def run_all(packets):
    alerts = [a for detector in DETECTORS for a in detector(packets)]
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a["severity"]], a["time"]))
