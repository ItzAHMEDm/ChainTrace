# ChainTrace

[![CI](https://github.com/ItzAHMEDm/ChainTrace/actions/workflows/ci.yml/badge.svg)](https://github.com/ItzAHMEDm/ChainTrace/actions/workflows/ci.yml)

A zero-dependency Python CLI for EVM/Ethereum on-chain fund-flow forensics, counterparty aggregation, and rapid peel-chain / pass-through detection.

## Key Features
- **Offline & Live Native/ERC-20 Support:** Parses exported Etherscan JSON dumps offline or queries the Etherscan v2 API (`txlist` for native ETH, or `--erc20` for `tokentx` token transfers such as USDT/USDC).
- **Exact `Decimal` Precision:** Converts raw Wei and ERC-20 base units with Python's `Decimal` module to prevent floating-point rounding errors.
- **Counterparty Aggregation:** Filters zero-value transactions and self-transfers (`from == to`), then computes total inflows, total outflows, net balance, and ranked counterparties.
- **Deduplicated Peel-Chain Detection:** Flags intermediary addresses that forward `>= 85%` of received same-asset funds within 15 minutes (`900s`), deduplicating repeated hop alerts.
- **Investigation Reports & Flow Graph:** Generates `trace_report.json` and `trace_report.html` containing an embedded Mermaid `flowchart LR` fund-flow diagram.

## Quick Start
Requires Python 3.11+ (standard library only; `pytest` for running unit tests).

```bash
# Offline trace against synthetic sample dataset
python chaintrace.py 0x1234567890abcdef1234567890abcdef12345678 --input sample_data/sample_txs.json --out trace_out

# Live Etherscan v2 ERC-20 token trace (requires your own API key)
python chaintrace.py 0xYOUR_TARGET_ADDRESS --erc20 --api-key YOUR_ETHERSCAN_KEY --out trace_out

# Run unit tests
pytest -v
```

## Example Output (Sample Dataset)
Running against `sample_data/sample_txs.json` flags two rapid peel-chain hops and generates the fund-flow graph below:

```mermaid
flowchart LR
    A0["0xaaaaaaaa..."] -->|"5.0 ETH"| B0["0x12345678..."]
    A1["0x12345678..."] -->|"4.8 ETH"| B1["0xbbbbbbbb..."]
    A2["0xbbbbbbbb..."] -->|"4.7 ETH"| B2["0xcccccccc..."]
```

```json
{
  "total_inflow_eth": 5.0,
  "total_outflow_eth": 4.8,
  "net_eth": 0.2,
  "risk_flags": [
    {
      "pattern": "Rapid Pass-Through / Peel-Chain Hop",
      "intermediary": "0x1234567890abcdef1234567890abcdef12345678",
      "next_hop": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "asset": "ETH",
      "inflow_eth": 5.0,
      "outflow_eth": 4.8,
      "delay_seconds": 240
    }
  ]
}
```

## Repository Structure
- `chaintrace.py` — Core CLI, Etherscan v2/offline loader, `Decimal` unit parser, peel-chain detector, and HTML/JSON/Mermaid reporter.
- `test_chaintrace.py` — `pytest` unit tests covering native ETH flows, peel-chain flagging, Mermaid generation, 6-decimal ERC-20 `USDT` precision, and self-transfer filtering.
- `sample_data/` — Synthetic EVM transaction dump for offline testing.
- `.github/workflows/ci.yml` — Automated CI running `pytest` across Python 3.11 and 3.12.

## License & Scope
Released under the [MIT License](LICENSE). All sample data uses synthetic placeholder addresses (`0xaaaa...`–`0xcccc...`).

Built by **Muhammad Ahmed** — BSc (Hons) Cyber Security & Digital Forensics, Leeds Beckett University ([ahmedmuhammad.me](https://ahmedmuhammad.me)).
