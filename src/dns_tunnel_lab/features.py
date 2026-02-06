from __future__ import annotations

import math


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def qname_stats(qname: str) -> dict:
    labels = [x for x in qname.strip('.').split('.') if x]
    return {
        "label_count": len(labels),
        "max_label_len": max((len(x) for x in labels), default=0),
        "qname_len": len(qname),
        "entropy": shannon_entropy(labels[0] if labels else ""),
    }
