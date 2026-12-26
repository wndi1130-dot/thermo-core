# THERMO-CORE (`thermo-referee` + `thermo-custodian`)

**Three-layer fail-closed quantitative verification stack in pure safe Rust + zero-dep Python: static Python/Jupyter leakage linter (`scan`, SARIF v2.1.0), compositional PiT DAG verifier (`check`) + black-box prefix-invariance oracle (`probe_causality`), adaptive ONS/Grid supermartingale E-Process & `e-BH` FDR gate (`gate`/`ebh`), and single-shot preregistration custodian.**

> **Why this repository exists**: AI agents and quant researchers can now generate plausible backtests at near-zero cost, making **independent temporal-leakage and multiple-testing rejection** the real bottleneck. On 10 years of real US ETF data (`2015–2024`, `2,516` trading days), **4 of 6 single-line look-ahead bugs fabricate fake anytime-valid E-Process passes (`MaxE` up to `10^41.42`, Sharpe `+8.39`) and collapse to noise (`MaxE ≤ 1.17`) when fixed**.

---

## Install & Try It in 15 Seconds (Zero Config, Any Python Repo or `.ipynb`)

### Option A: Prebuilt 3-OS Python Wheel & Standalone Binaries (`v0.3.0`, Zero Rust Toolchain)
Download the prebuilt `.whl` (bundles the native `thermo-referee` binary + zero-dep `thermo_referee` Python package) or standalone Linux / macOS / Windows executable from **[GitHub Releases `v0.3.0`](https://github.com/wndi1130-dot/thermo-core/releases/tag/v0.3.0)**:

```bash
# Install directly from a v0.3.0 wheel (bundles `thermo-referee` CLI + `import thermo_referee`)
pip install https://github.com/wndi1130-dot/thermo-core/releases/download/v0.3.0/thermo_referee-0.3.0-<platform_tag>.whl

# Or install the Rust CLI directly via Cargo
cargo install --git https://github.com/wndi1130-dot/thermo-core --tag v0.3.0 thermo-referee
```

### Option B: `pre-commit` Hook (Block Look-Ahead Leaks Before Every Commit)
```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/wndi1130-dot/thermo-core
    rev: v0.3.0
    hooks:
      - id: thermo-referee-scan
```

### Quickstart CLI & Python API
```bash
# 1. Scan any Python backtest script, notebook (.ipynb), or repository for 12 look-ahead traps (TR001–TR012)
thermo-referee scan examples/lookahead_illusion
thermo-referee scan examples/lookahead_illusion --format sarif > referee.sarif

# 2. Pipe a zero-dependency Python CPI-revision backtest trace straight into the PiT DAG verifier
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode leaky | thermo-referee check - --json
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode pit   | thermo-referee check - --json

# 3. Run 5 canonical adversarial PiT fixtures + Ramdas (2023) E-Process RLVR gate + exact S3 CPU benchmark
thermo-referee demo
thermo-referee bench --days 1000 --features 20 --runs 11
```

```python
import thermo_referee

# Static scan (returns exit code 2 on leaks, 0 when clean)
code, report = thermo_referee.scan("examples/lookahead_illusion")

# Black-box F_t-measurability causality oracle (works on any strategy_fn(df))
probe = thermo_referee.probe_causality(my_strategy_fn, df)
assert probe.verdict == "PASS", probe.reason
```

---

## Empirical Proofs (`[V]` Verified on Real Data & Real Open-Source Repos)

### 1. Real-World Open-Source Field Audit (`113,595` Lines Across 4 Iconic Repos in `0.78s`)
Full line-by-line report in [docs/REAL_WORLD_REPO_AUDIT.md](docs/REAL_WORLD_REPO_AUDIT.md). Scanning 4 unseen, high-star Python quant repos (`AI4Finance-Foundation/FinRL`, `kernc/backtesting.py`, `polakowo/vectorbt`, `ranaroussi/quantstats`) at **`~146,000 lines/sec`** surfaced real, verified look-ahead bugs:
- **`FinRL` (`examples/FinRL_PortfolioOptimizationEnv_Demo.ipynb`, Cell 14 → 15, `TR004`)**: Fits `GroupByScaler(MaxAbsScaler).fit_transform(portfolio_raw_df)` over the full `2011–2022` panel **before** splitting `2011–2019` train vs `2020–2022` test sets.
- **`FinRL` (`finrl/applications/stock_trading/fundamental_stock_trading.py:306`, `TR003`)**: Runs `processed_full.bfill(axis="rows")` on quarterly `EPS`/`BPS`/`DPS` ratios **before** `data_split`, leaking future quarterly earnings backward across days and tickers.
- **`backtesting.py` (`doc/examples/Trading with Machine Learning.py:138` & `.ipynb`, `TR007`)**: Calls `train_test_split(X, y, test_size=.5, random_state=0)` with default `shuffle=True` on sequential financial time series.
- **`backtesting.py` (`backtesting/lib.py:473`, `TR003`)**: `TrailingStrategy.set_atr_periods` backfills the first `100` bars (`0..99`) with bar `100`'s future 100-day ATR via `.rolling(periods).mean().bfill()`.
- Field-driven hardening (`v0.2.1 → v0.2.2`) excluded `53` unit-test fixture findings (`--include-tests` opt-in) and reduced non-test findings from `39 → 26` (`-33.3%`; `-71.7%` overall across `234` non-test files, `-92.2%` on `vectorbt`).

### 2. The 10-Year Look-Ahead Illusion (`2015–2024` Real US ETFs, `5 bps/turnover`)

Full methodology & reproducible runner in [docs/LOOKAHEAD_ILLUSION_BENCHMARK.md](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md) and [examples/lookahead_illusion/](examples/lookahead_illusion/).

| Trap (`2015–2024`, 14 US ETFs) | Leaky Sharpe | **True PiT Sharpe** | **Illusion (`ΔSR`)** | Ramdas `MaxE` (Leaky → PiT) | `thermo-referee scan` |
|---|---:|---:|---:|---|---|
| **1. Same-Bar Unlagged Close (`SPY`)** | **`+8.39`** | **`-0.74`** | **`+9.13`** | **`10^41.42` (PASS) → `1.17` (FAIL)** | **`TR006` / `CLEAN`** |
| **2. Centered 20d Rolling MA (`SPY`)** | **`+2.51`** | **`+0.23`** | **`+2.29`** | **`10^10.30` (PASS) → `1.10` (FAIL)** | **`TR002` / `CLEAN`** |
| **3. Full-Sample Z-Score (`TLT`)** | **`+0.33`** | **`+0.01`** | **`+0.33`** | `1.45` → `1.00` (FAIL) | **`TR004` / `CLEAN`** |
| **4. Backward-Fill Missing Bars (`QQQ`)** | **`+2.57`** | **`+0.00`** | **`+2.57`** | **`10^5.67` (PASS) → `1.00` (FAIL)** | **`TR003` / `CLEAN`** |
| **5. Full-Sample Top-3 Survivorship (`14 ETFs`)** | **`+0.63`** | **`-0.12`** | **`+0.75`** | `5.71` → `1.27` (FAIL) | **`TR009` / `CLEAN`** |
| **6. Forward As-Of Monthly Regime (`SPY`)** | **`+0.97`** | **`-0.17`** | **`+1.14`** | **`28.18` (PASS) → `1.10` (FAIL)** | **`TR005` / `CLEAN`** |

- **`thermo-referee scan` & `probe_causality` (`[V]`)**: Static `scan` caught **`6 / 6` leaky traps** with **`0 / 6` false positives** on PiT fixed scripts; black-box `probe_causality` caught multi-bar leaks (`02`, `03`, `05`, `06`, plus 2D weight matrices, sparse NaN `bfill`, and event-style indices) without reading source code while passing all `6 / 6` PiT scripts.

---

## Verified Engineering Scorecard (`[V]`)

| Component | Verified Result |
|---|---|
| **Safety & Hygiene** | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, **0** network crates, **0** lint suppressions |
| **Cross-Platform CI** | `thermo-referee` verified on **`ubuntu-latest` + `macos-latest` + `windows-latest`**; full workspace + `WindowsHostResourceProbe` verified on **`windows-latest`** |
| **Static Leakage Linter (`scan`)** | Pure-Rust Python lexer + `.ipynb` notebook cell parser + **12 rules (`TR001`–`TR012`)** + `# thermo-referee: ignore` + **SARIF v2.1.0** GitHub Code Scanning output |
| **PiT DAG Verifier (`check`/`bench`)** | `22,000` nodes / `59,980` edges / `1,000` decisions (11 runs median, exact `S3` comparator + 100-DAG exhaustive-path oracle): **`16.34 ms`** vs **`663.32 ms`** = **`40.58×`** (`verdicts_match = true`) |
| **Statistical RLVR Gate (`gate` / `ebh`)** | Ramdas (2023) 4-point Grid + Waudby-Smith & Ramdas (2024, *JRSS-B*) Adaptive ONS betting supermartingale + combined `0.5*Grid + 0.5*ONS` mixture (`--method combined`), Wang & Ramdas (2022, *JRSS-B*) `e-BH` FDR (`ebh`), Lo (2002)-scaled JKP (2023) Empirical-Bayes Sharpe, fail-closed CSV header & flag validation |
| **Black-Box Causality Oracle (`python/thermo_pit.py`)** | `probe_causality(strategy_fn, df)`: mutation-safe prefix-invariance oracle supporting 1D Series, 2D weight matrices, sparse event indices, NaN-adjacent cuts, multi-ticker `time_col` panels, and determinism/past-sensitivity guards (`PASS`/`LEAK`/`NON_DETERMINISTIC`/`INCONCLUSIVE`) |
| **Preregistration Custodian** | Single-shot hash-chained ledger, typed binary & `2026+` futures maturity CSV scanning, `!Clone` monotonic runtime probes, `$0` reference caller (`b3_free_carry_ref_caller`) |
| **Falsification Archive (`v6 → v9`)** | Complete cross-market falsification ledger (`$18.28` paid spend, `M=44`, `0/10` standalone + `0/10` KRX Layer 2 filters) in [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) |

---

## Repository Map

- [crates/thermo-referee/](crates/thermo-referee/) — Static Python/Jupyter leakage linter (`scan`), PiT DAG provenance verifier (`check`/`demo`/`bench`), and Ramdas E-Process RLVR gate (`gate`)
- [python/thermo_pit.py](python/thermo_pit.py) — Single-file zero-dependency Python runtime PiT tracker piping straight into `thermo-referee check - --json`
- [examples/lookahead_illusion/](examples/lookahead_illusion/) — 6 paired (`leaky` vs `pit`) runnable Python backtests reproducing the 10-year US ETF benchmark
- [docs/REAL_WORLD_REPO_AUDIT.md](docs/REAL_WORLD_REPO_AUDIT.md) — Field audit of 4 iconic open-source quant repos (`FinRL`, `backtesting.py`, `vectorbt`, `quantstats`, `113,595` lines in `0.78s`)
- [docs/LOOKAHEAD_ILLUSION_BENCHMARK.md](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md) — Full 10-year empirical proof, `TR001`–`TR012` rule table, and GitHub Code Scanning SARIF setup
- [crates/thermo-custodian/](crates/thermo-custodian/) — Fail-closed preregistration custodian, 41 adversarial tests, `$0` reference caller (`examples/b3_free_carry_ref_caller.rs`)
- [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) — Complete `v6 → v9` cross-market empirical falsification whitepaper
- [.github/workflows/ci.yml](.github/workflows/ci.yml) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE) (MIT)

## Scope & Honest Limitations
- `thermo-referee scan` detects syntactic and intra-file dataflow look-ahead patterns without executing Python; inter-procedural aliases across custom C extensions or external vintage databases should be paired with runtime DAG certification (`python/thermo_pit.py` → `thermo-referee check -`).
- `thermo-referee gate` guarantees anytime-valid Type-I error control (`P_0(sup_t E_t >= M/α) <= α`) strictly under the conditional null `E[D_t | F_{t-1}] <= 0` and an ex-ante fixed lower bound `D_t >= -b` a.s. (any violation fails closed).
- `thermo-custodian` is an in-process Rust governance library, not an OS/kernel sandbox or live alpha engine.
