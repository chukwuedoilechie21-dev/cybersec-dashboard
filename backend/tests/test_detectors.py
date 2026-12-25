import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detectors import (  # noqa: E402
    SYN, ACK, detect_cleartext_protocols, detect_large_outbound_transfer,
    detect_port_scans, detect_syn_flood, run_all,
)


def pkt(t, src, dst, dport, flags=SYN, proto="TCP", length=60):
    return {"t": t, "src": src, "dst": dst, "proto": proto, "sport": 40000, "dport": dport, "length": length, "flags": flags}


def test_port_scan_detected():
    packets = [pkt(i * 0.1, "10.0.0.5", "10.0.0.9", 1000 + i) for i in range(30)]
    alerts = detect_port_scans(packets)
    assert len(alerts) == 1
    assert alerts[0]["source"] == "10.0.0.5" and alerts[0]["severity"] == "high"


def test_few_ports_is_not_a_scan():
    packets = [pkt(i, "10.0.0.5", "10.0.0.9", 80 + i) for i in range(5)]
    assert detect_port_scans(packets) == []


def test_slow_scan_outside_window_is_not_flagged():
    # 30 ports but one every 5 seconds: never 15 distinct ports inside a 10 second window.
    packets = [pkt(i * 5, "10.0.0.5", "10.0.0.9", 1000 + i) for i in range(30)]
    assert detect_port_scans(packets) == []


def test_repeated_connections_to_one_port_is_not_a_scan():
    packets = [pkt(i * 0.01, "10.0.0.5", "10.0.0.9", 443) for i in range(500)]
    assert detect_port_scans(packets) == []


def test_syn_flood_detected():
    packets = [pkt(5 + i / 300, f"198.51.100.{i % 250 + 1}", "10.0.0.9", 80) for i in range(300)]
    alerts = detect_syn_flood(packets)
    assert len(alerts) == 1 and alerts[0]["target"] == "10.0.0.9:80"


def test_normal_handshakes_are_not_a_flood():
    packets = [pkt(i / 300, "10.0.0.5", "10.0.0.9", 80, flags=SYN | ACK) for i in range(300)]
    assert detect_syn_flood(packets) == []


def test_large_outbound_transfer_detected():
    packets = [pkt(i, "192.168.1.23", "198.51.100.99", 8443, flags=ACK, length=1500) for i in range(4000)]
    alerts = detect_large_outbound_transfer(packets)
    assert len(alerts) == 1 and "MB" in alerts[0]["detail"]


def test_internal_to_internal_transfer_is_ignored():
    packets = [pkt(i, "192.168.1.23", "192.168.1.50", 8443, flags=ACK, length=1500) for i in range(4000)]
    assert detect_large_outbound_transfer(packets) == []


def test_cleartext_telnet_flagged_but_not_the_syn():
    packets = [pkt(0, "10.0.0.5", "10.0.0.1", 23, flags=SYN), pkt(1, "10.0.0.5", "10.0.0.1", 23, flags=ACK)]
    alerts = detect_cleartext_protocols(packets)
    assert len(alerts) == 1 and "Telnet" in alerts[0]["detail"]


def test_alerts_sorted_high_severity_first():
    packets = [pkt(0, "10.0.0.5", "10.0.0.1", 23, flags=ACK)]
    packets += [pkt(1 + i * 0.1, "10.0.0.7", "10.0.0.9", 2000 + i) for i in range(30)]
    severities = [a["severity"] for a in run_all(packets)]
    assert severities == sorted(severities, key=["high", "medium", "low"].index)
