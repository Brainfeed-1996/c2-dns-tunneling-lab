from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from .scoring import ScoringStrategy, HeuristicScoringStrategy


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


def detect(infile: Path, strategy: Optional[ScoringStrategy] = None) -> dict:
    if strategy is None:
        strategy = HeuristicScoringStrategy()
        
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
            "score": strategy.calculate(agg),
        }
        for src, agg in by_src.items()
    }
    return results
