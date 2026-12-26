#!/usr/bin/env python3
"""Reproducible 10-Year US ETF Look-Ahead Illusion Benchmark Runner (2015–2024).

Runs the 6 paired leaky vs Point-in-Time backtests in this directory on local
daily ETF CSVs (`date,open,high,low,close,adj_close,volume`), pipes each daily
return stream into `thermo-referee gate`, and scans all 12 files with
`thermo-referee scan`.

Usage:
    python examples/lookahead_illusion/run_benchmark.py \
        --data-dir /path/to/us_etf_2015_2024 \
        --referee-bin target/release/thermo-referee
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

ETF_SYMS = [
    "SPY", "QQQ", "TLT", "GLD", "IWM", "XLK", "XLF",
    "XLE", "XLV", "XLI", "XLY", "XLP", "XLU", "XLB",
]


def load_module(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(path.stem, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def calc_metrics(ret: pd.Series) -> dict[str, float]:
    r = ret.dropna().to_numpy(dtype=float)
    n = len(r)
    eq = np.cumprod(1.0 + r)
    years = n / 252.0
    cagr = (eq[-1] ** (1.0 / years) - 1.0) if eq[-1] > 0 else -1.0
    peak = np.maximum.accumulate(eq)
    mdd = float(np.max(1.0 - eq / peak))
    mu = float(np.mean(r))
    sd = float(np.std(r, ddof=1))
    sr = (mu / sd) * math.sqrt(252.0) if sd > 1e-12 else 0.0
    return {
        "n_days": n,
        "cagr_pct": cagr * 100.0,
        "mdd_pct": mdd * 100.0,
        "sharpe": sr,
        "min_daily_pct": float(np.min(r)) * 100.0,
    }


def run_referee_gate(referee_bin: str, ret: pd.Series, b_bound: float) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as fh:
        fh.write("ret\n")
        for v in ret.dropna():
            fh.write(f"{float(v):.10f}\n")
        tmp_path = fh.name
    try:
        proc = subprocess.run(
            [
                referee_bin,
                "gate",
                tmp_path,
                "--downside-bound",
                f"{b_bound:.4f}",
                "--family-size",
                "1",
                "--days-per-year",
                "252",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return json.loads(proc.stdout)
    finally:
        os.unlink(tmp_path)


def run_referee_scan(referee_bin: str, script_path: Path) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        [referee_bin, "scan", str(script_path), "--format", "json", "--fail-on", "high"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 6-trap Look-Ahead Illusion benchmark.")
    parser.add_argument("--data-dir", required=True, help="Directory with 14 US ETF CSVs (2015–2024)")
    parser.add_argument("--referee-bin", default="target/release/thermo-referee")
    parser.add_argument("--downside-bound", type=float, default=0.12)
    parser.add_argument("--out-json", default="")
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    examples_dir = Path(__file__).resolve().parent

    spy = pd.read_csv(data_dir / "SPY.csv")
    tlt = pd.read_csv(data_dir / "TLT.csv")
    qqq = pd.read_csv(data_dir / "QQQ.csv")
    panel = pd.DataFrame(
        {
            s: pd.read_csv(data_dir / f"{s}.csv", parse_dates=["date"]).set_index("date")["adj_close"]
            for s in ETF_SYMS
        }
    ).dropna()

    traps = [
        ("01_unlagged_close", "TR006", "Same-Bar Unlagged Close Execution (SPY)", spy),
        ("02_centered_ma", "TR002", "Centered 20d Rolling MA (SPY)", spy),
        ("03_full_sample_zscore", "TR004", "Full-Sample Z-Score Mean-Reversion (TLT)", tlt),
        ("04_bfill_gaps", "TR003", "Backward-Fill 15% Missing Bars (QQQ)", qqq),
        ("05_survivorship_topk", "TR009", "Full-Sample Top-3 Survivorship vs 14-ETF EW", panel),
        ("06_macro_asof_forward", "TR005", "Forward As-Of Monthly Regime Join (SPY)", spy),
    ]

    rows = []
    print(
        f"{'Trap':42s} | {'SR_leak':>7s} -> {'SR_pit':>7s} | {'dSR':>6s} | "
        f"{'log10(E)_L':>10s} -> {'MaxE_P':>6s} | {'Scan_L':>6s} | {'Scan_P':>5s}"
    )
    print("-" * 116)
    for stem, expected_rule, label, inp in traps:
        p_leak = examples_dir / f"{stem}_leaky.py"
        p_pit = examples_dir / f"{stem}_pit.py"
        r_leak = load_module(p_leak).run_strategy(inp)
        r_pit = load_module(p_pit).run_strategy(inp)
        m_leak, m_pit = calc_metrics(r_leak), calc_metrics(r_pit)
        g_leak = run_referee_gate(args.referee_bin, r_leak, args.downside_bound)
        g_pit = run_referee_gate(args.referee_bin, r_pit, args.downside_bound)
        code_l, scan_l = run_referee_scan(args.referee_bin, p_leak)
        code_p, scan_p = run_referee_scan(args.referee_bin, p_pit)
        rules_l = sorted({f["rule_id"] for f in scan_l["findings"]})
        rules_p = sorted({f["rule_id"] for f in scan_p["findings"]})
        delta_sr = m_leak["sharpe"] - m_pit["sharpe"]
        rows.append(
            {
                "stem": stem,
                "expected_rule": expected_rule,
                "label": label,
                "leaky": {**m_leak, **g_leak, "scan_exit": code_l, "scan_rules": rules_l},
                "pit": {**m_pit, **g_pit, "scan_exit": code_p, "scan_rules": rules_p},
                "sharpe_illusion_delta": delta_sr,
            }
        )
        print(
            f"{label:42s} | {m_leak['sharpe']:+7.2f} -> {m_pit['sharpe']:+7.2f} | {delta_sr:+6.2f} | "
            f"{g_leak['log10_max_e']:10.2f} -> {g_pit['max_e_value']:6.2f} | "
            f"{','.join(rules_l):>6s} | {'CLEAN' if not rules_p else ','.join(rules_p):>5s}"
        )

    if args.out_json:
        Path(args.out_json).write_text(json.dumps({"traps": rows}, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
