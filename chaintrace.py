"""ChainTrace: On-chain EVM wallet fund-flow forensics, peel-chain detector, and HTML/JSON reporter."""

from __future__ import annotations

import argparse
import html
import json
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any


def load_transactions(input_path: Path | None, address: str, api_key: str = "") -> list[dict[str, Any]]:
    """Load transactions from local JSON dump or public Etherscan-compatible API."""
    if input_path is not None:
        raw = json.loads(input_path.read_text(encoding="utf-8"))
        return list(raw.get("result", raw) if isinstance(raw, dict) else raw)

    url = (
        f"https://api.etherscan.io/v2/api?chainid=1&module=account&action=txlist"
        f"&address={address}&startblock=0&endblock=99999999&sort=asc"
    )
    if api_key:
        url += f"&apikey={api_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "ChainTrace/0.1"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if str(payload.get("status")) != "1" and not isinstance(payload.get("result"), list):
        raise RuntimeError(payload.get("message") or "Explorer API returned no transactions")
    return list(payload.get("result") or [])


def trace_fund_flows(seed_address: str, transactions: list[dict[str, Any]]) -> dict[str, Any]:
    """Trace inflows, outflows, counterparties, and rapid pass-through / peel-chain flags."""
    seed = seed_address.lower().strip()
    inflows: dict[str, float] = defaultdict(float)
    outflows: dict[str, float] = defaultdict(float)
    addr_in_events: dict[str, list[tuple[int, float]]] = defaultdict(list)
    addr_out_events: dict[str, list[tuple[int, float, str]]] = defaultdict(list)
    edges: list[dict[str, Any]] = []

    for tx in transactions:
        frm = str(tx.get("from") or "").lower().strip()
        to = str(tx.get("to") or "").lower().strip()
        if not frm or not to:
            continue
        ts = int(tx.get("timeStamp") or 0)
        val_eth = int(tx.get("value") or 0) / 1e18
        if val_eth <= 0:
            continue

        edges.append({"from": frm, "to": to, "value_eth": round(val_eth, 6), "timestamp": ts, "hash": tx.get("hash", "")})
        addr_in_events[to].append((ts, val_eth))
        addr_out_events[frm].append((ts, val_eth, to))

        if to == seed:
            inflows[frm] += val_eth
        if frm == seed:
            outflows[to] += val_eth

    # Detect rapid pass-through / peel-chain behavior (inflow followed within 900s by >=85% outflow)
    flags: list[dict[str, Any]] = []
    for addr, ins in addr_in_events.items():
        outs = addr_out_events.get(addr, [])
        for in_ts, in_val in ins:
            if in_val < 0.05:
                continue
            for out_ts, out_val, dst in outs:
                delta = out_ts - in_ts
                if 0 <= delta <= 900 and out_val >= in_val * 0.85:
                    flags.append(
                        {
                            "pattern": "Rapid Pass-Through / Peel-Chain Hop",
                            "intermediary": addr,
                            "next_hop": dst,
                            "inflow_eth": round(in_val, 4),
                            "outflow_eth": round(out_val, 4),
                            "delay_seconds": delta,
                        }
                    )

    total_in = round(sum(inflows.values()), 6)
    total_out = round(sum(outflows.values()), 6)
    top_outflows = sorted(
        [{"address": k, "total_eth": round(v, 6)} for k, v in outflows.items()],
        key=lambda x: x["total_eth"],
        reverse=True,
    )
    top_inflows = sorted(
        [{"address": k, "total_eth": round(v, 6)} for k, v in inflows.items()],
        key=lambda x: x["total_eth"],
        reverse=True,
    )

    return {
        "seed_address": seed,
        "transactions_analyzed": len(edges),
        "total_inflow_eth": total_in,
        "total_outflow_eth": total_out,
        "net_eth": round(total_in - total_out, 6),
        "top_inflows": top_inflows[:10],
        "top_outflows": top_outflows[:10],
        "risk_flags": flags,
        "edges": edges,
    }


def write_trace_reports(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "trace_report.json"
    html_path = out_dir / "trace_report.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    flag_rows = "\n".join(
        f"<tr><td>{html.escape(f['pattern'])}</td><td><code>{html.escape(f['intermediary'])}</code></td>"
        f"<td><code>{html.escape(f['next_hop'])}</code></td><td>{f['outflow_eth']} ETH ({f['delay_seconds']}s)</td></tr>"
        for f in report["risk_flags"]
    ) or "<tr><td colspan='4'>No rapid pass-through flags detected.</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ChainTrace — {html.escape(report['seed_address'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}
table{{width:100%;border-collapse:collapse;margin-top:12px}}th,td{{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}}
th{{background:#1e293b}}</style></head>
<body><h1>ChainTrace Fund-Flow Investigation</h1>
<p><strong>Seed Address:</strong> <code>{html.escape(report['seed_address'])}</code></p>
<p><strong>Total Inflow:</strong> {report['total_inflow_eth']} ETH | <strong>Total Outflow:</strong> {report['total_outflow_eth']} ETH | <strong>Edges:</strong> {report['transactions_analyzed']}</p>
<h2>Pass-Through &amp; Peel-Chain Flags</h2>
<table><thead><tr><th>Pattern</th><th>Intermediary</th><th>Next Hop</th><th>Transferred</th></tr></thead>
<tbody>{flag_rows}</tbody></table></body></html>"""
    html_path.write_text(html_doc, encoding="utf-8")
    return json_path, html_path


def main() -> None:
    parser = argparse.ArgumentParser(description="EVM on-chain fund-flow forensics analyzer")
    parser.add_argument("address", help="Seed 0x address to trace")
    parser.add_argument("--input", type=Path, help="Local JSON file of Etherscan-style transactions")
    parser.add_argument("--api-key", default="", help="Optional Etherscan API key for live lookup")
    parser.add_argument("--out", type=Path, default=Path("chaintrace_output"))
    args = parser.parse_args()

    txs = load_transactions(args.input, args.address, api_key=args.api_key)
    report = trace_fund_flows(args.address, txs)
    j, h = write_trace_reports(report, args.out)
    print(f"Traced {report['transactions_analyzed']} transfers -> {j}, {h}")


if __name__ == "__main__":
    main()
