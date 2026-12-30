"""ChainTrace: On-chain EVM wallet fund-flow forensics, peel-chain detector, and HTML/JSON reporter."""

from __future__ import annotations

import argparse
import html
import json
import urllib.request
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from typing import Any


def load_transactions(
    input_path: Path | None, address: str, api_key: str = "", action: str = "txlist"
) -> list[dict[str, Any]]:
    """Load native or ERC-20 transactions from local JSON dump or Etherscan v2 API."""
    if input_path is not None:
        raw = json.loads(input_path.read_text(encoding="utf-8"))
        return list(raw.get("result", raw) if isinstance(raw, dict) else raw)

    url = (
        f"https://api.etherscan.io/v2/api?chainid=1&module=account&action={action}"
        f"&address={address}&startblock=0&endblock=99999999&sort=asc"
    )
    if api_key:
        url += f"&apikey={api_key}"
    req = urllib.request.Request(url, headers={"User-Agent": "ChainTrace/0.2"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if str(payload.get("status")) != "1" and not isinstance(payload.get("result"), list):
        raise RuntimeError(payload.get("message") or "Explorer API returned no transactions")
    return list(payload.get("result") or [])


def _parse_amount(tx: dict[str, Any]) -> tuple[Decimal, str]:
    """Convert raw Wei or ERC-20 base units to exact Decimal amount without float precision loss."""
    decimals = int(tx.get("tokenDecimal") or 18)
    symbol = str(tx.get("tokenSymbol") or "ETH").upper()
    raw_val = Decimal(str(tx.get("value") or "0"))
    scale = Decimal(10) ** decimals
    return raw_val / scale, symbol


def trace_fund_flows(seed_address: str, transactions: list[dict[str, Any]]) -> dict[str, Any]:
    """Trace inflows, outflows, counterparties, and deduplicated rapid pass-through / peel-chain flags."""
    seed = seed_address.lower().strip()
    inflows: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    outflows: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    addr_in_events: dict[str, list[tuple[int, Decimal, str]]] = defaultdict(list)
    addr_out_events: dict[str, list[tuple[int, Decimal, str, str]]] = defaultdict(list)
    edges: list[dict[str, Any]] = []

    for tx in transactions:
        frm = str(tx.get("from") or "").lower().strip()
        to = str(tx.get("to") or "").lower().strip()
        if not frm or not to or frm == to:
            continue
        ts = int(tx.get("timeStamp") or 0)
        val_dec, symbol = _parse_amount(tx)
        if val_dec <= 0:
            continue

        val_f = float(round(val_dec, 6))
        edges.append(
            {
                "from": frm,
                "to": to,
                "value_eth": val_f,
                "asset": symbol,
                "timestamp": ts,
                "hash": tx.get("hash", ""),
            }
        )
        addr_in_events[to].append((ts, val_dec, symbol))
        addr_out_events[frm].append((ts, val_dec, to, symbol))

        if to == seed and symbol == "ETH":
            inflows[frm] += val_dec
        if frm == seed and symbol == "ETH":
            outflows[to] += val_dec

    # Detect rapid pass-through / peel-chain behavior (inflow followed within 900s by >=85% outflow)
    flags: list[dict[str, Any]] = []
    seen_hops: set[tuple[str, str, int, int, str]] = set()
    min_eth = Decimal("0.05")
    ratio = Decimal("0.85")
    for addr, ins in addr_in_events.items():
        outs = addr_out_events.get(addr, [])
        for in_ts, in_val, in_sym in ins:
            if in_sym == "ETH" and in_val < min_eth:
                continue
            for out_ts, out_val, dst, out_sym in outs:
                if out_sym != in_sym or dst == addr:
                    continue
                delta = out_ts - in_ts
                key = (addr, dst, in_ts, out_ts, in_sym)
                if 0 <= delta <= 900 and out_val >= in_val * ratio and key not in seen_hops:
                    seen_hops.add(key)
                    flags.append(
                        {
                            "pattern": "Rapid Pass-Through / Peel-Chain Hop",
                            "intermediary": addr,
                            "next_hop": dst,
                            "asset": in_sym,
                            "inflow_eth": float(round(in_val, 4)),
                            "outflow_eth": float(round(out_val, 4)),
                            "delay_seconds": delta,
                        }
                    )

    total_in = float(round(sum(inflows.values(), Decimal("0")), 6))
    total_out = float(round(sum(outflows.values(), Decimal("0")), 6))
    top_outflows = sorted(
        [{"address": k, "total_eth": float(round(v, 6))} for k, v in outflows.items()],
        key=lambda x: x["total_eth"],
        reverse=True,
    )
    top_inflows = sorted(
        [{"address": k, "total_eth": float(round(v, 6))} for k, v in inflows.items()],
        key=lambda x: x["total_eth"],
        reverse=True,
    )

    mermaid_lines = ["flowchart LR"]
    for idx, e in enumerate(edges[:30]):
        s_lbl = e["from"][:10]
        d_lbl = e["to"][:10]
        mermaid_lines.append(f'    A{idx}["{s_lbl}..."] -->|"{e["value_eth"]} {e["asset"]}"| B{idx}["{d_lbl}..."]')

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
        "mermaid_graph": "\n".join(mermaid_lines),
    }


def write_trace_reports(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "trace_report.json"
    html_path = out_dir / "trace_report.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    flag_rows = "\n".join(
        f"<tr><td>{html.escape(f['pattern'])}</td><td><code>{html.escape(f['intermediary'])}</code></td>"
        f"<td><code>{html.escape(f['next_hop'])}</code></td><td>{f['outflow_eth']} {html.escape(f.get('asset', 'ETH'))} ({f['delay_seconds']}s)</td></tr>"
        for f in report["risk_flags"]
    ) or "<tr><td colspan='4'>No rapid pass-through flags detected.</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ChainTrace — {html.escape(report['seed_address'])}</title>
<style>body{{font-family:Inter,Segoe UI,Arial,sans-serif;background:#F7F7FB;color:#12111A;padding:24px}}
table{{width:100%;border-collapse:collapse;margin-top:12px;background:#fff}}th,td{{border:1px solid #E6E4F0;padding:8px;text-align:left;font-size:13px}}
th{{background:#F1F0F8}}pre{{background:#fff;border:1px solid #E6E4F0;padding:12px;border-radius:8px;overflow:auto}}</style></head>
<body><h1>ChainTrace Fund-Flow Investigation</h1>
<p><strong>Seed Address:</strong> <code>{html.escape(report['seed_address'])}</code></p>
<p><strong>Total Inflow:</strong> {report['total_inflow_eth']} ETH | <strong>Total Outflow:</strong> {report['total_outflow_eth']} ETH | <strong>Edges:</strong> {report['transactions_analyzed']}</p>
<h2>Pass-Through &amp; Peel-Chain Flags</h2>
<table><thead><tr><th>Pattern</th><th>Intermediary</th><th>Next Hop</th><th>Transferred</th></tr></thead>
<tbody>{flag_rows}</tbody></table>
<h2>Mermaid Fund-Flow Graph</h2>
<pre>{html.escape(report.get('mermaid_graph', ''))}</pre></body></html>"""
    html_path.write_text(html_doc, encoding="utf-8")
    return json_path, html_path


def main() -> None:
    parser = argparse.ArgumentParser(description="EVM on-chain fund-flow forensics analyzer")
    parser.add_argument("address", help="Seed 0x address to trace")
    parser.add_argument("--input", type=Path, help="Local JSON file of Etherscan-style transactions")
    parser.add_argument("--erc20", action="store_true", help="Fetch ERC-20 token transfers (tokentx) instead of native ETH")
    parser.add_argument("--api-key", default="", help="Optional Etherscan API key for live lookup")
    parser.add_argument("--out", type=Path, default=Path("chaintrace_output"))
    args = parser.parse_args()

    action = "tokentx" if args.erc20 else "txlist"
    txs = load_transactions(args.input, args.address, api_key=args.api_key, action=action)
    report = trace_fund_flows(args.address, txs)
    j, h = write_trace_reports(report, args.out)
    print(f"Traced {report['transactions_analyzed']} transfers -> {j}, {h}")


if __name__ == "__main__":
    main()
