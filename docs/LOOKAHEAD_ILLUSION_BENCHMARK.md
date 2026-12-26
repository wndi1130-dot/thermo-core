# The Look-Ahead Illusion: Real-Data Sharpe & E-Value Collapse Across 6 Canonical Traps (`2015–2024`)

> **Core Empirical Finding**: Even an anytime-valid sequential hypothesis test — the **Ramdas–Grünwald–Vovk–Shafer (2023, *Statistical Science*)** 4-point grid mixture bounded supermartingale E-Process — is **completely fooled by single-line temporal leakage**. Across 10 years of real US ETF daily data (`2015-01-02` to `2024-12-31`, `2,516` trading days, 14 ETFs, `5 bps` per unit turnover = `10 bps` on a `-1 → +1` position flip, strictly pre-2025), **4 of 6 canonical look-ahead bugs fabricate fake E-Process passes (`MaxE` from `28.2` up to `10^41.42`, headline Sharpe up to `+8.39`) and collapse to noise (`MaxE ≤ 1.17`) when the single leak is fixed**; the remaining 2 traps (`TR004`, `TR009`) inflate Sharpe by `+0.33` and `+0.75` while staying below `E >= 20`.

---

## 1. Motivation & Academic Grounding

Modern quantitative research and financial AI agents suffer from a two-layer failure mode documented across recent literature:

1. **Pervasive Code-Level Data Leakage**: Yang et al. (*ASE* 2022) audited >100,000 public notebooks and showed that pre-split preprocessing (`fit_transform`, `bfill`, unshifted features) is widespread; Kapoor & Narayanan (*Patterns* 2023) demonstrated that data leakage invalidates published ML benchmarks across scientific domains.
2. **Pretrained LLM Look-Ahead & Memorization**: Glasserman & Lin (2024) and Sarkar & Vafa (2025) showed that LLMs evaluated on historical financial text inside their pretraining window suffer both memorization leakage and distraction effects that simple entity anonymization fails to eliminate.
3. **Why Statistical Gates Alone Fail**: Multiple-testing corrections — Bailey & López de Prado (2014) Deflated Sharpe Ratio, Jensen–Kelly–Pedersen (*JF* 2023) Empirical-Bayes shrinkage, and Ramdas et al. (*Stat. Sci.* 2023) anytime-valid E-Processes — all assume the evaluated return stream $D_t$ is **$\mathcal{F}_{t-1}$-adapted (causal)**. If a single line violates causality, the conditional null $\mathbb{E}[D_t \mid \mathcal{F}_{t-1}] \le 0$ breaks and sequential wealth explodes.

Therefore, verification must be **two-stage and fail-closed**:
$$G = \mathbb{1}\left\{\text{StaticScanClean} \;\wedge\; \text{PiT\_DAG\_Pass} \;\wedge\; \max_{1 \le t \le T} E_t \ge M/\alpha \;\wedge\; \text{RiskOK}\right\}$$

---

## 2. Experimental Protocol (Reproducible via `examples/lookahead_illusion/run_benchmark.py`)

- **Dataset**: 14 real US ETFs (`SPY`, `QQQ`, `TLT`, `GLD`, `IWM`, `XLK`, `XLF`, `XLE`, `XLV`, `XLI`, `XLY`, `XLP`, `XLU`, `XLB`), daily adjusted close bars strictly from **`2015-01-02` through `2024-12-31`** (`2,516` trading days; `2025–2026` remains sealed and untouched). Run `examples/lookahead_illusion/run_benchmark.py --data-dir <csv_dir> --referee-bin target/release/thermo-referee` to reproduce every row below.
- **Transaction Costs**: Uniform `5 bps` per unit turnover (`10 bps` on a full `-1 → +1` flip) across all 6 pairs, with aligned evaluation slices. *(Note: Trap 5 compares static ex-post full-sample top-3 winners against a causal monthly-rebalanced trailing 12-month top-3 portfolio, so monthly turnover costs naturally apply to the causal strategy; Trap 6 uses synthetic month-end realized SPY return regimes published at month-end `+15d` to isolate the `merge_asof(direction="forward")` release-lag mechanism rather than an external ALFRED macro series.)*
- **Statistical Gate (`thermo-referee gate`)**: Ramdas (2023) 4-point grid mixture bounded supermartingale (`Λ = {1/16, 1/4, 1/2, 1}`, log-sum-exp `log10_max_e` with no artificial `exp(60)` truncation, single-claim `α = 0.05` threshold `E >= 20`, `days_per_year = 252`) + JKP (2023) Empirical-Bayes Sharpe (`τ = 0.25`). We apply a uniform benchmark-wide daily downside cap `b = 0.12` (12%, consistent with NYSE Level-1/Level-2 7%–13% daily circuit-breaker scale, `0` bound violations across all 12 runs; in live strategy promotion, `b` must always be locked strictly ex ante before inspecting returns).
- **Static Scanner (`thermo-referee scan`)**: Pure-Rust Python lexer + logical-statement analyzer (`crates/thermo-referee/src/scanner.rs`) run on all 12 runnable scripts in `examples/lookahead_illusion/`.

---

## 3. Master Results Table (`2015–2024` Real US ETFs, `6` Paired Traps)

| # | Trap & Asset | Leaky Sharpe | **True PiT Sharpe** | **Illusion (`ΔSR`)** | Ramdas `MaxE` (Leaky → PiT) | `thermo-referee scan` (Leaky / PiT) |
|---|---|---:|---:|---:|---|---|
| 1 | **Same-Bar Unlagged Close (`SPY`)** | **`+8.39`** | **`-0.74`** | **`+9.13`** | **`10^41.42` (FAKE PASS) → `1.17` (FAIL)** | **`TR006` (exit 2) / `CLEAN` (0)** |
| 2 | **Centered 20d Rolling MA (`SPY`)** | **`+2.51`** | **`+0.23`** | **`+2.29`** | **`10^10.30` (FAKE PASS) → `1.10` (FAIL)** | **`TR002` (exit 2) / `CLEAN` (0)** |
| 3 | **Full-Sample Z-Score (`TLT`)** | **`+0.33`** | **`+0.01`** | **`+0.33`** | `1.45` (`10^0.16`, FAIL) → `1.00` (FAIL) | **`TR004` (exit 2) / `CLEAN` (0)** |
| 4 | **Backward-Fill 15% Missing Bars (`QQQ`)** | **`+2.57`** | **`+0.00`**\* | **`+2.57`** | **`10^5.67` (`466k`, FAKE PASS) → `1.00` (FAIL)** | **`TR003` (exit 2) / `CLEAN` (0)** |
| 5 | **Full-Sample Top-3 Survivorship (`14 ETFs` vs EW)** | **`+0.63`** | **`-0.12`** | **`+0.75`** | `5.71` (`10^0.76`, FAIL) → `1.27` (FAIL) | **`TR009` (exit 2) / `CLEAN` (0)** |
| 6 | **Forward As-Of Monthly Regime (`SPY`)** | **`+0.97`** | **`-0.17`** | **`+1.14`** | **`28.18` (`10^1.45`, FAKE PASS) → `1.10` (FAIL)** | **`TR005` (exit 2) / `CLEAN` (0)** |

*\*Note on Trap 4 (`04_bfill_gaps`): Because trades trigger only on missing-bar timestamps, causal `.ffill()` carries forward the prior close (`pct_change == 0.0`), producing zero trades and `0.00` return by construction — mathematically illustrating that a dropped timestamp carries zero causal information, whereas `.bfill()` secretly copies tomorrow's price backward to fabricate `+2.57` Sharpe out of pure missingness.*

### Key Takeaways
- **Every leaky trap inflated Sharpe (`+0.33` to `+9.13`)**: 4 of 6 bypassed the Ramdas (2023) `MaxE >= 20` gate despite `0` downside-bound violations (`b = 0.12`), and all 4 collapsed to `MaxE <= 1.17` once the single leak was fixed.
- **`thermo-referee scan` caught `6 / 6` leaky scripts and flagged `0 / 6` PiT fixed scripts** in single-digit milliseconds across all 12 files (`examples/lookahead_illusion/`).
- **Important statistical caveat**: Observing zero violations `D_t >= -b` on a finite sample does not prove the true return distribution is bounded below by `-b` (rare left-tail shocks worse than `-b` violate the supermartingale hypothesis). When feeding e-values into `thermo-referee ebh` (Wang & Ramdas 2022 `e-BH` FDR), pass valid e-values (`final_e_value` at a fixed horizon or calibrated running maximum), never unadjusted `max_e_value`.
- **Two-layer complementarity (`scan` + `probe_causality`)**: Running the black-box prefix-invariance oracle (`python/thermo_pit.py::probe_causality`) on all 12 real-data scripts detects multi-bar leaks (`02_centered_ma`, `03_full_sample_zscore`, `05_survivorship_topk`, `06_macro_asof_forward`) without reading source code while passing all 6 PiT scripts; same-bar execution (`01_unlagged_close`) is $\mathcal{F}_t$-measurable in PnL space and is caught by static rule `TR006` (or by probing pre-shift signals).

---

## 4. Static Rule Catalog (`TR001`–`TR012`)

| Rule ID | Severity | Slug | What It Catches |
|---|---|---|---|
| `TR001` | `CRITICAL` | `future-negative-shift` | `.shift(-N)` / `.shift(periods=-N)` / `.pct_change(-N)` / `.diff(-N)` / Polars `.lead(N)` outside exact single-target label assignments (`y`, `target`, `label`, `fwd_ret`) |
| `TR002` | `CRITICAL` | `centered-rolling-window` | `.rolling(..., center=True)` averaging future observations into timestamp `t` |
| `TR003` | `CRITICAL` | `backward-fill-imputation` | `.bfill()`, `.backward_fill()`, `.fillna(method="bfill"\|"backfill")`, Polars `.fill_null(strategy="backward")`, non-causal `.interpolate()` (PyTorch `F.interpolate` exempt) |
| `TR004` | `CRITICAL` | `global-full-sample-transform` | Pre-split `.fit_transform()`, `qcut()`/`cut()`, full-series `(x - x.mean()) / x.std()`, time-series `.rank(pct=True)` (`axis=1`/`"columns"`/`groupby` exempt) |
| `TR005` | `CRITICAL` | `forward-or-nearest-asof-join` | `merge_asof(..., direction="forward"\|"nearest")`, Polars `join_asof(..., strategy="forward"\|"nearest")` (both method and free-import forms) |
| `TR006` | `HIGH` | `unlagged-same-bar-execution` | Multiplying unlagged signal/position by same-bar returns without top-level `.shift(1)` |
| `TR007` | `HIGH` | `non-chronological-cv-split` | `train_test_split()` without `shuffle=False`, `KFold()`, `StratifiedKFold()` (both free and module-prefixed calls) |
| `TR008` | `HIGH` | `unlagged-macro-or-fundamental-merge` | Exact-date `merge()` on macro/fundamental/COT tables (`cpi`, `gdp`, `payems`, `cot`, `fred`, `earnings`) without release/vintage timestamps |
| `TR009` | `HIGH` | `full-sample-survivorship-selection` | Full-sample `.nlargest()` / `.nsmallest()` asset selection without rolling/expanding/`iloc`/`loc`/slice bounds |
| `TR010` | `HIGH` | `opaque-llm-pretraining-leak` | Pretrained LLM/sentiment API calls (`gpt-*`, `claude-*`, `gemini-*`, `finbert`, `pipeline("sentiment-analysis")`) without an explicit non-`None` `pretraining_cutoff` / `knowledge_cutoff` / `pit_cutoff` guard |
| `TR011` | `MEDIUM` | `zero-trading-costs` | Explicit `commission=0`, `fees=0`, `fee=0`, `slippage=0` (or `False`/`None`; non-zero hex like `0x10` exempt) |
| `TR012` | `MEDIUM` | `uncorrected-grid-optimization` | Selecting `max`/`idxmax`/`argmax` Sharpe across a loop or generator comprehension without DSR / E-Process / holdout / walk-forward control (`max(sharpe, 0.0)` exempt) |

Inline suppressions follow Ruff conventions: `# thermo-referee: ignore TR001` or `# noqa: TR001` (unrelated `# noqa: E501` comments never suppress `thermo-referee` rules).

---

## 5. Drop-In GitHub Code Scanning (SARIF v2.1.0)

```yaml
name: PiT Leakage Gate
on: [push, pull_request]
jobs:
  referee-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/wndi1130-dot/thermo-core thermo-referee
      - run: thermo-referee scan . --format sarif > referee.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: referee.sarif
      - run: thermo-referee scan . --fail-on high
```

## 6. Honest Scope & Limitations
- Static scanning (`thermo-referee scan`) catches syntactic & intra-file dataflow leakage patterns without executing Python; complex inter-procedural aliases across custom C extensions, multi-line local z-score splits, or opaque external vintage databases should be paired with runtime DAG certification (`python/thermo_pit.py` → `thermo-referee check - --json`).
- All 6 empirical demonstrations use public daily US ETF data (`2015–2024`, pre-2025) and are intended as deterministic, reproducible proofs of look-ahead distortion — not live trading strategies.
