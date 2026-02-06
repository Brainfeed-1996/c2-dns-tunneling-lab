from __future__ import annotations

import json
import random
import string
from datetime import datetime, timezone
from pathlib import Path

from dns_tunnel_lab.features import qname_stats


BENIGN_BASE = ["example.com", "github.com", "microsoft.com", "cloudflare.com", "wikipedia.org"]


def _rand_label(n: int, alphabet: str) -> str:
    return "".join(random.choice(alphabet) for _ in range(n))


def generate_event(tunnelish: bool) -> dict:
    ts = datetime.now(timezone.utc).isoformat()
    src_ip = f"10.0.{random.randint(0,9)}.{random.randint(2,254)}"

    if not tunnelish:
        base = random.choice(BENIGN_BASE)
        sub = random.choice(["www", "api", "cdn", "img", "static", "mail", ""])
        qname = f"{sub + '.' if sub else ''}{base}"
        qtype = random.choice(["A", "AAAA", "TXT", "CNAME"])
        rcode = random.choices(["NOERROR", "NXDOMAIN"], weights=[0.96, 0.04])[0]
    else:
        # A tunneling-like pattern: many unique, long, high-entropy first labels.
        base = random.choice(["telemetry.example", "metrics.example", "edge.example"])
        alphabet = string.ascii_lowercase + string.digits
        first = _rand_label(random.randint(25, 55), alphabet)
        depth = random.randint(3, 6)
        middle = ".".join(_rand_label(random.randint(8, 20), alphabet) for _ in range(depth - 2))
        qname = f"{first}.{middle}.{base}"
        qtype = random.choice(["TXT", "A"])
        rcode = random.choices(["NOERROR", "NXDOMAIN"], weights=[0.6, 0.4])[0]

    evt = {
        "ts": ts,
        "src_ip": src_ip,
        "qname": qname,
        "qtype": qtype,
        "rcode": rcode,
    }
    evt.update(qname_stats(qname))
    return evt


def simulate(out_path: Path, n: int = 1000, tunnelish_ratio: float = 0.15, seed: int | None = 1337) -> None:
    if seed is not None:
        random.seed(seed)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for _ in range(n):
            tunnelish = random.random() < tunnelish_ratio
            f.write(json.dumps(generate_event(tunnelish)) + "\n")
