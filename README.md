# ChainTrace

An EVM/Ethereum on-chain fund-flow forensics CLI for tracing inflows, outflows, and rapid peel-chain pass-through hops.

## Features
- **Offline & Live Analysis:** Parses exported Etherscan JSON dumps or queries Etherscan v2 API directly.
- **Fund-Flow Aggregation:** Summarizes inflows, outflows, net balances, and ranked counterparties.
- **Peel-Chain & Pass-Through Detection:** Flags intermediary addresses forwarding `>= 85%` of received ETH within 15 minutes.
- **Investigation Reports:** Generates `trace_report.json` and `trace_report.html`.

## Quick Start
```bash
python chaintrace.py 0x1234567890abcdef1234567890abcdef12345678 --input sample_data/sample_txs.json --out trace_out
pytest -v
```

*Built by Ahmed Muhammad (`BSc Cyber Security & Digital Forensics`).*
