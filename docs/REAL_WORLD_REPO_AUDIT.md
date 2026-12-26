# Real-World Open-Source Field Audit (`thermo-referee scan` v0.2.2)

> **Purpose**: Test `thermo-referee scan` on **unseen, real-world, high-star open-source Python quantitative finance & financial RL repositories** (read-only static analysis, zero external code execution) to measure real-world throughput, expose real false positives, harden the scanner, and verify genuine look-ahead bugs in the wild.

---

## 1. Audited Corpus & Before/After Hardening Summary (`[V]`)

Audited on `2026-12-26` (shallow `git clone --depth 1`, exact commit SHAs pinned below, Windows x86-64 release binary):

| Repository | Pinned Commit | Non-Test Files | Non-Test Lines | Scan Time (`v0.2.2`) | Baseline (`v0.2.1`) | Hardened (`v0.2.2`) | Noise Delta |
|---|---|---:|---:|---:|---:|---:|---:|
| **`AI4Finance-Foundation/FinRL`** | `f99a934` | `93` | `22,498` | **`117.6 ms`** | `17` | **`11`** | **`-35.3%`** |
| **`kernc/backtesting.py`** | `ca2e261` | `19` | `5,519` | **`47.2 ms`** | `7` | **`7`** | `0.0%` |
| **`polakowo/vectorbt`** | `44f994f` | `110` | `72,748` | **`584.9 ms`** | `64` | **`5`** | **`-92.2%`** |
| **`ranaroussi/quantstats`** | `d1a214f` | `12` | `12,830` | **`28.6 ms`** | `4` | **`3`** | **`-25.0%`** |
| **Total (4 Repos)** | — | **`234`** | **`113,595`** | **`778.3 ms` (`~146k lines/s`)** | **`92`** | **`26`** | **`-71.7%`** |

*(Note: `TauricResearch/TradingAgents @ d25ed95` was also inspected and confirmed migrated primarily to TypeScript with only 1 auxiliary site-build `.py` file, yielding 0 findings.)*

---

## 2. Verified Real-World Look-Ahead & Validation Findings (Line-by-Line Confirmed)

Every finding below was manually inspected in its surrounding source/notebook cells:

### A. `AI4Finance-Foundation/FinRL` (`f99a934`)

1. **Global Full-Sample `MaxAbsScaler` Before Train/Test Split (`TR004 CRITICAL`)** — `examples/FinRL_PortfolioOptimizationEnv_Demo.ipynb` [Cell 14 → Cell 15]:
   - **Cell 14**: `portfolio_norm_df = GroupByScaler(by="tic", scaler=MaxAbsScaler).fit_transform(portfolio_raw_df)`
   - **Cell 15**: Splits `portfolio_norm_df` into `df_portfolio_train` (`2011-01-01 .. 2019-12-31`) and `2020` / `2021` / `2022` test splits.
   - **Impact**: Every asset's `2011–2019` training price is divided by its **future `2020–2022` all-time maximum**, encoding future multi-year winners directly into training observations.
   - **Fix**: Split `portfolio_raw_df` chronologically first; fit `GroupByScaler` strictly on `df_train` and call `.transform()` on `2020–2022` splits (or compute strictly causal expanding/rolling scaling).

2. **Un-grouped Backward Fill of Quarterly Fundamental Ratios (`TR003 CRITICAL`)** — `finrl/applications/stock_trading/fundamental_stock_trading.py:306`:
   - **Code**: `processed_full = processed_full.bfill(axis="rows")` (line 306), followed by `PE`/`PB`/`Div_yield` computation (lines 309–311) and `data_split(processed_full, TRAIN_START_DATE, ...)` (lines 323–324).
   - **Impact**: Copies future quarterly `EPS`, `BPS`, `DPS`, and financial ratios backward into trading days *before* earnings were reported (and across ticker boundaries when leading rows are missing, since `bfill(axis="rows")` is not grouped by `tic`).
   - **Fix**: Group by `tic`, align strictly on actual SEC/filing announcement dates (`merge_asof(..., direction="backward")`), and use causal `.ffill()` only.

3. **Core Preprocessor Leading-NaN `.ffill().bfill()` (`TR003 CRITICAL`)** — `examples/FinRL_StockTrading_2026_1_data.py:97`, `finrl/meta/preprocessor/preprocessors.py:176,180`, `finrl/meta/data_processors/processor_yahoofinance.py:525`, `finrl/meta/data_processors/processor_eodhd.py:403`:
   - **Impact**: Backfills leading missing values for late-listed tickers or uninitialized indicators with future values before splitting train/test periods.

4. **Uncorrected Ensemble Model Selection by Raw Max Sharpe (`TR012 MEDIUM`)** — `finrl/agents/stablebaselines3/models.py:687`:
   - **Code**: `max_mod = list(MODELS.keys())[np.argmax(sharpes)]` — selects among multiple RL agents on raw validation Sharpe without DSR, JKP shrinkage, or E-Process multiplicity gating.

### B. `kernc/backtesting.py` (`ca2e261`)

5. **Shuffled `train_test_split` on Sequential Financial Time Series (`TR007 HIGH`)** — `doc/examples/Trading with Machine Learning.py:138` & `.ipynb` [Cell 8]:
   - **Code**: `X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=.5, random_state=0)` (default `shuffle=True`).
   - **Impact**: Mixes future bars into `X_train` when evaluating out-of-sample kNN classification accuracy on overlapping multi-day price features.
   - **Fix**: Pass `shuffle=False` (or use `TimeSeriesSplit` / Purged Embargoed K-Fold).

6. **Backward-Filled Initial 100-Bar ATR in `TrailingStrategy` (`TR003 CRITICAL`)** — `backtesting/lib.py:473`:
   - **Code**: `atr = pd.Series(tr).rolling(periods).mean().bfill().values` (`periods=100` default).
   - **Impact**: Bars `0..98` receive bar `99`'s future 100-day average true range to size trailing stop-losses.
   - **Fix**: Use `.expanding(min_periods=1).mean()` during the warmup window, or leave warmup bars as `NaN` (no trailing stop until `periods` bars have elapsed).

---

## 3. Honest Classification of Remaining Findings (Library Utilities & Context)

Static analysis cannot know whether a file is an end-user trading strategy or a low-level generic DataFrame library utility. Across the remaining `v0.2.2` findings in library internals:
- **`vectorbt` (`5` findings across `72,748` lines)**: `portfolio/base.py:4201` (`self.close.ffill().bfill()`) and `generic/accessors.py:1654,1669` are explicit library methods (`vbt.bfill`, `vbt.fit_transform`, leading-NaN close fill) rather than user strategy bugs.
- **`quantstats` (`3` findings across `12,830` lines)**: `utils.py:574,655` (`.ffill().bfill()` on risk-free series / metrics prep) and `stats.py:3344` (`ends.shift(-1)` drawdown-end index alignment) are post-hoc performance analytics helpers, not forward trading signals.
- **`backtesting.py`**: `_plotting.py:359` (`equity.interpolate(inplace=True)`) is strictly for Bokeh chart rendering; `lib.py:367–368` (`shift(-1)`) is a synthetic OHLC randomizer (`random_ohlc_data`).

---

## 4. Five Scanner Hardening Improvements Driven Directly by This Field Audit (`v0.2.1 → v0.2.2`)

Running on 4 real external repos immediately exposed 5 false-positive classes that synthetic unit tests missed — all fixed and locked with regression tests in `crates/thermo-referee/tests/adversarial_scanner.rs`:

1. **Skip unit-test suites by default (`--include-tests` opt-in)**: Eliminated `63` unit-test fixture FPs (`vectorbt/tests/`, `FinRL/unit_tests/`).
2. **Exempt PyTorch RL minibatch `advantages` normalization**: `(advantages - advantages.mean()) / (advantages.std(dim=0) + 1e-5)` is PPO minibatch normalization, not a full-sample time-series z-score.
3. **Exempt explicit fixed-bin `pd.cut(..., bins=fixed_bins)`**: Only data-dependent quantile/bin derivation triggers `TR004`.
4. **Exempt transposed cross-sectional `.T.rank(pct=True)`** (caught in `quantstats/stats.py:73`).
5. **Skip `def` function-signature defaults (`def from_signals(..., fees=0.0):`) & `Config(...)` mappings** (caught in `vectorbt`).
