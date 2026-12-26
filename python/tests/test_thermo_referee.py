"""End-to-end tests for the `thermo_referee` Python package and bundled Rust CLI."""

from __future__ import annotations

import os
import random
from pathlib import Path

import pytest

import thermo_referee
from thermo_referee import PitSession, probe_causality


REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "examples" / "lookahead_illusion"


def test_version_and_cli_version():
    assert thermo_referee.__version__ == "0.3.0"
    proc = thermo_referee.run_cli(["--version"])
    assert proc.returncode == 0
    assert "0.3.0" in proc.stdout


def test_scan_multi_path_precommit_style():
    leaky1 = EXAMPLES_DIR / "01_unlagged_close_leaky.py"
    leaky2 = EXAMPLES_DIR / "02_centered_ma_leaky.py"
    pit1 = EXAMPLES_DIR / "01_unlagged_close_pit.py"
    pit2 = EXAMPLES_DIR / "02_centered_ma_pit.py"

    code_leaky, rep_leaky = thermo_referee.scan(leaky1, leaky2, fail_on="high", fmt="json")
    assert code_leaky == 2
    assert isinstance(rep_leaky, dict)
    assert rep_leaky["files_scanned"] == 2
    assert len(rep_leaky["findings"]) >= 2

    code_clean, rep_clean = thermo_referee.scan(pit1, pit2, fail_on="medium", fmt="json")
    assert code_clean == 0
    assert isinstance(rep_clean, dict)
    assert rep_clean["files_scanned"] == 2
    assert len(rep_clean["findings"]) == 0


def test_pit_session_verify_with_referee():
    leaky = PitSession("pytest-leaky-cpi")
    leaky.add_vintage(
        "cpi",
        event_time_utc="2023-12-31T23:59:59Z",
        release_time_utc="2024-02-13T13:30:00Z",
        vintage_id="rev-1",
    )
    leaky.add_decision("dec", parents=["cpi"], decision_cutoff_utc="2024-01-31T21:00:00Z")
    code, out = leaky.verify_with_referee()
    assert code == 2
    assert out["verdict"] == "LEAK"

    clean = PitSession("pytest-pit-cpi")
    clean.add_vintage(
        "cpi",
        event_time_utc="2023-12-31T23:59:59Z",
        release_time_utc="2024-01-11T13:30:00Z",
        vintage_id="initial",
    )
    clean.add_decision("dec", parents=["cpi"], decision_cutoff_utc="2024-01-31T21:00:00Z")
    code_ok, out_ok = clean.verify_with_referee()
    assert code_ok == 0
    assert out_ok["verdict"] == "PASS"


def test_probe_causality_with_pandas_if_installed():
    pd = pytest.importorskip("pandas")
    idx = pd.date_range("2024-01-01", periods=60, freq="D")
    df = pd.DataFrame({"close": [100.0 + i * 0.5 + (i % 5) for i in range(60)]}, index=idx)

    causal_rep = probe_causality(lambda d: d["close"].rolling(5).mean().fillna(0.0), df)
    assert causal_rep.verdict == "PASS"

    leaky_rep = probe_causality(lambda d: d["close"].rolling(5, center=True).mean().fillna(0.0), df)
    assert leaky_rep.verdict == "LEAK"
    assert leaky_rep.estimated_horizon_bars and leaky_rep.estimated_horizon_bars >= 1

    const_rep = probe_causality(lambda d: pd.Series(1.0, index=d.index), df)
    assert const_rep.verdict == "INCONCLUSIVE"

    nondet_rep = probe_causality(
        lambda d: d["close"] + pd.Series([random.random() for _ in range(len(d))], index=d.index),
        df,
    )
    assert nondet_rep.verdict == "NON_DETERMINISTIC"


def test_backward_compat_thermo_pit_import():
    if str(REPO_ROOT / "python") in os.sys.path:
        import thermo_pit

        assert thermo_pit.PitSession is PitSession
        assert thermo_pit.probe_causality is probe_causality
