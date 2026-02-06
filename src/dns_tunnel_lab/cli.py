from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from dns_tunnel_lab.detect import detect
from dns_tunnel_lab.simulate import simulate

app = typer.Typer(add_completion=False)
console = Console()


@app.command()
def simulate_cmd(out: Path = typer.Option(..., "--out", help="Output JSONL path"),
                 n: int = typer.Option(1000, help="Number of events"),
                 tunnelish_ratio: float = typer.Option(0.15, help="Fraction of tunnelish events")):
    simulate(out, n=n, tunnelish_ratio=tunnelish_ratio)
    console.print(f"Wrote {n} events to {out}")


@app.command()
def detect_cmd(infile: Path = typer.Option(..., "--infile", exists=True, help="Input JSONL"),
               top: int = typer.Option(10, help="Top N sources"),
               as_json: bool = typer.Option(False, help="Print raw JSON")):
    results = detect(infile)
    if as_json:
        console.print_json(json.dumps(results))
        raise typer.Exit()

    rows = sorted(results.items(), key=lambda kv: kv[1]["score"], reverse=True)[:top]
    t = Table(title="DNS tunneling-like detection (by source)")
    t.add_column("src_ip")
    t.add_column("score", justify="right")
    t.add_column("total", justify="right")
    t.add_column("nxd_rate", justify="right")
    t.add_column("uniq_rate", justify="right")
    t.add_column("max_qname", justify="right")
    t.add_column("max_label", justify="right")
    t.add_column("max_ent", justify="right")

    for src, r in rows:
        t.add_row(
            src,
            f"{r['score']:.1f}",
            str(r["total"]),
            f"{r['nxdomain_rate']:.2f}",
            f"{r['unique_qname_rate']:.2f}",
            str(r["max_qname_len"]),
            str(r["max_label_len"]),
            f"{r['max_entropy']:.2f}",
        )

    console.print(t)


if __name__ == "__main__":
    app()
