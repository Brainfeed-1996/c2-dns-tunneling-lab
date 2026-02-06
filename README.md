# c2-dns-tunneling-lab

A **defensive** lab to understand and detect **DNS tunneling-like** behaviors using **synthetic data**.

This repo includes:

- A **simulator** that generates DNS query logs (JSONL) and optional PCAPs
- A **detector** that scores domains/clients using heuristics common in tunneling detection:
  - long QNAMEs / long labels
  - high label entropy
  - unusual subdomain depth
  - high NXDOMAIN rate
  - high unique-subdomain rate

It is intentionally built to be safe: it does **not** implement real C2, exfiltration, or payload transport.

**Author: Olivier Robert-Duboille**

## Safety / scope

- The simulator produces **synthetic** DNS events and (optionally) a PCAP containing DNS queries to a local IP.
- No data is encoded from your filesystem.
- Use this project for blue-team learning, testing parsers, and experimenting with detection logic.

## Quickstart

```bash
python -m venv .venv && . .venv/Scripts/activate
pip install -e .

# Generate sample logs
python -m dns_tunnel_lab.cli simulate --out data/out.jsonl --n 2000

# Detect suspicious sources/domains
python -m dns_tunnel_lab.cli detect --infile data/out.jsonl --top 20
```

## Output format

Each event is JSON with fields like:

- `ts` (RFC3339)
- `src_ip`
- `qname`
- `qtype`
- `rcode`
- `label_count`, `max_label_len`, `qname_len`, `entropy`

## License

MIT
