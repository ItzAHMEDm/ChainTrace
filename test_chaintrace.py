"""Unit tests for ChainTrace EVM fund-flow and peel-chain analysis."""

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

    j, h = write_trace_reports(report, tmp_path / "out")
    assert j.exists() and h.exists()
    assert "Rapid Pass-Through" in h.read_text(encoding="utf-8")
