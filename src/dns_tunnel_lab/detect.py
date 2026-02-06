from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Aggregate:
    total: int = 0
    nxdomain: int = 0
    max_qname_len: int = 0
    max_label_len: int = 0
    max_entropy: float = 0.0
    unique_qnames: set[str] | None = None

    def __post_init__(self):
        if self.unique_qnames is None:
            self.unique_qnames = set()


def score(agg: Aggregate) -> float:
    if agg.total == 0:
        return 0.0
    nxd_rate = agg.nxdomain / agg.total
    uniq_rate = len(agg.unique_qnames) / agg.total

    # Weighted heuristic score (0..100-ish)
    s = 0.0
    s += min(30.0, (agg.max_qname_len / 120.0) * 30.0)
    s += min(20.0, (agg.max_label_len / 63.0) * 20.0)
    s += min(25.0, (agg.max_entropy / 5.0) * 25.0)
    s += min(15.0, nxd_rate * 40.0)
    s += min(15.0, uniq_rate * 30.0)
    return s


def detect(infile: Path) -> dict:
    by_src: dict[str, Aggregate] = defaultdict(Aggregate)

    with infile.open("r", encoding="utf-8") as f:
        for line in f:
            evt = json.loads(line)
            src = evt.get("src_ip", "unknown")
            agg = by_src[src]
            agg.total += 1
            agg.nxdomain += 1 if evt.get("rcode") == "NXDOMAIN" else 0
            agg.max_qname_len = max(agg.max_qname_len, int(evt.get("qname_len", 0)))
            agg.max_label_len = max(agg.max_label_len, int(evt.get("max_label_len", 0)))
            agg.max_entropy = max(agg.max_entropy, float(evt.get("entropy", 0.0)))
            agg.unique_qnames.add(evt.get("qname", ""))

    results = {
        src: {
            "total": agg.total,
            "nxdomain_rate": agg.nxdomain / agg.total if agg.total else 0.0,
            "unique_qname_rate": len(agg.unique_qnames) / agg.total if agg.total else 0.0,
            "max_qname_len": agg.max_qname_len,
            "max_label_len": agg.max_label_len,
            "max_entropy": agg.max_entropy,
            "score": score(agg),
        }
        for src, agg in by_src.items()
    }
    return results
