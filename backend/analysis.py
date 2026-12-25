"""Turns a list of packet records into the summary numbers the dashboard shows."""
from collections import Counter

from detectors import run_all


def _bucket_size(duration):
    """Pick a bucket (in seconds) so the timeline has roughly 60 bars."""
    return max(1, int(round(duration / 60))) if duration > 0 else 1


def analyze(packets, skipped=0):
    if not packets:
        return {"summary": {"packets": 0, "bytes": 0, "duration": 0, "skipped": skipped},
                "protocols": [], "top_talkers": [], "timeline": [], "alerts": []}

    packets = sorted(packets, key=lambda p: p["t"])
    start, end = packets[0]["t"], packets[-1]["t"]
    duration = end - start
    bucket = _bucket_size(duration)

    protocols = Counter(p["proto"] for p in packets)
    sent = Counter()
    for p in packets:
        sent[p["src"]] += p["length"]

    timeline = {}
    for p in packets:
        slot = int((p["t"] - start) // bucket)
        entry = timeline.setdefault(slot, {"packets": 0, "bytes": 0})
        entry["packets"] += 1
        entry["bytes"] += p["length"]
    n_slots = int(duration // bucket) + 1

    return {
        "summary": {
            "packets": len(packets), "bytes": sum(p["length"] for p in packets),
            "duration": round(duration, 2), "start": start, "skipped": skipped,
            "bucket_seconds": bucket,
        },
        "protocols": [{"name": k, "packets": v} for k, v in protocols.most_common()],
        "top_talkers": [{"address": a, "bytes": b} for a, b in sent.most_common(5)],
        "timeline": [{"offset": i * bucket, **timeline.get(i, {"packets": 0, "bytes": 0})} for i in range(n_slots)],
        "alerts": [{**a, "time": round(a["time"] - start, 2)} for a in run_all(packets)],
    }
