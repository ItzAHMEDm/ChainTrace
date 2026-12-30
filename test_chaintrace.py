"""Unit tests for ChainTrace EVM fund-flow, ERC-20 Decimal precision, and peel-chain analysis."""

from pathlib import Path

from chaintrace import load_transactions, trace_fund_flows, write_trace_reports


def test_trace_and_peel_chain_detection(tmp_path: Path) -> None:
    sample = Path(__file__).resolve().parent / "sample_data" / "sample_txs.json"
    seed = "0x1234567890abcdef1234567890abcdef12345678"
    txs = load_transactions(sample, seed)
    report = trace_fund_flows(seed, txs)

    assert report["total_inflow_eth"] == 5.0
    assert report["total_outflow_eth"] == 4.8
    assert len(report["risk_flags"]) >= 2
    assert "flowchart LR" in report["mermaid_graph"]

    j, h = write_trace_reports(report, tmp_path / "out")
    assert j.exists() and h.exists()
    assert "Rapid Pass-Through" in h.read_text(encoding="utf-8")


def test_erc20_decimal_and_self_transfer_exclusion() -> None:
    txs = [
        {"from": "0xaaa", "to": "0xbbb", "value": "1000000000", "tokenDecimal": "6", "tokenSymbol": "USDT", "timeStamp": "1000"},
        {"from": "0xbbb", "to": "0xccc", "value": "950000000", "tokenDecimal": "6", "tokenSymbol": "USDT", "timeStamp": "1200"},
        {"from": "0xbbb", "to": "0xbbb", "value": "500000000", "tokenDecimal": "6", "tokenSymbol": "USDT", "timeStamp": "1250"},
    ]
    report = trace_fund_flows("0xaaa", txs)
    assert report["transactions_analyzed"] == 2
    assert len(report["risk_flags"]) == 1
    assert report["risk_flags"][0]["asset"] == "USDT"
    assert report["risk_flags"][0]["outflow_eth"] == 950.0
