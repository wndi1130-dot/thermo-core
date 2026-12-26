# THERMO-WORLD (`v6 → v9`) Master Empirical Falsification Report

> **Executive Summary**: Across four sequential research cycles (`v6` US Equities, `v7` CME/OPRA Options, `v8/#4` CME Futures & Treasury Auctions, and `v9` KRX Equities/ETFs + Crypto Perpetuals), **100% of standalone alpha candidates were empirically falsified before risking live capital or consuming sealed out-of-sample holdouts.**
> Total paid market-data expenditure across the entire program: **`$18.28`** (`v6–v8`), with **`$0.00`** spent in `v9` (`~$106.72` Databento credit preserved) and **100% of `2025–2026` sealed holdouts untouched**.

---

## 1. Complete Cross-Arena Falsification Ledger (`[V]`)

| Program | Arena & Hypothesis | Data Spend | Cumulative Trials | Empirical Failure Mode | Disposition |
|---|---|---:|---:|---|---|
| **`v6` (`axq-chokepoint`)** | US Equities microstructure & multi-factor | `$13.26` | — | Post-cost alpha & P0-8 domain retirement | **KILLED** |
| **`v7` (`thermo-v7-rv`)** | CME / OPRA options relative value | `$5.02` | — | Live bid/ask spread & execution friction exceeded gross edge | **KILLED** |
| **`v8` (`thermo-v8-cot`)** | CME futures COT & cross-sectional carry/trend | `$0.00` | — | Alpha decay & institutional crowding; 1-Lot physical minimum `$2M–$5M` | **KILLED** |
| **`#4` (Treasury Auction)** | 5Y/10Y/30Y Treasury auction intraday pressure | `$0.00` | — | Net-of-cost K0 triage fail-closed | **KILLED** |
| **`v9` KRX `A-KRX-01`** | Same-index KRX ETF 5-pair relative value (15y) | `$0.00` | `M=12` | Next-day reversion `+0.78..+4.82 bps` < `7.25 bps` 4-leg floor | **KILLED** |
| **`v9` KRX `O1` / `O2`** | Causal lead-lag diffusion & cluster-leader momentum (25y, 5 panels) | `$0.00` | `M=12` | `O1 SR=-0.34..+0.08`; `O2` beat naive mom by `+0.43` SR on 5/5 panels but collapsed on KOSDAQ (`-0.18/-0.52`) & `2016–19 (-0.89)` | **KILLED** |
| **`v9` KRX `O3-E` / `O3-M`** | Tax-free domestic ETF rotation (15y) | `$0.00` | `M=12` | `O3-E SR=0.47, MDD=35.7%`; `O3-M` lost to `NoSector` control (`SR 0.70, MDD 7.29%`) | **KILLED** |
| **`v9` KRX `K-Last-1`** | Peer-residual liquidity capitulation reversal (survivorship-free 2020–24) | `$0.00` | `M=18` | Falling knives: KOSPI `SR=-1.19`, KOSDAQ `SR=-1.68`, Combined `SR=-1.86, NWt=-4.37` | **KILLED** |
| **`v9` KRX `K-Last-2`** | Hierarchical cross-asset risk parity + `153130` cash carry (14y) | `$0.00` | `M=18` | Raw `SR=1.19` collapsed to `SR_carry_excess=0.46 < 1.00` (identical to no-trend control) | **KILLED** |
| **`v9` Crypto `B2`** | Single-venue beta/cluster-neutral perp carry + 8h reversal (30 coins, 3y) | `$0.00` | `M=24` | Cross-coin residual drift & turnover: Binance `SR=-2.81`, Bybit `SR=-2.62` | **KILLED** |
| **`v9` Crypto `B1`** | Cross-venue (Binance × Bybit) delta-neutral funding dispersion (30 coins, 3y) | `$0.00` | `M=30` | **Illiquidity slippage mirage**: live L2 `$10k` book-walk flipped `SR +3.13 → -4.14 (Taker) / -3.46 (Maker)`; `t+2h` delay killed `82%` of price PnL | **KILLED** |
| **`v9` Crypto `B3` (Standalone)** | Single-venue Binance Spot Long × Perp Short Cash-and-Carry (30 coins, 3y exact `1,096d`) | `$0.00` | `M=44` | **Blocker 1 & 2 PASSED** (`Resid=$0.000000`, `738,870` `markPriceKlines` bars `0` liquidations, `MinMR 16.59x–52.50x`, `t+3h` delay immune); **Blocker 3 FAILED**: 20% cycle deployment + 10% 0% USDT reserve capped `C_BTCETH` at `5.65%` (`H=-0.85pp` vs `6.50%` CRO hurdle), `A_CausLiq` failed joint stress `exMDD=2.45% > 2.00%` | **KILLED (Standalone)** · **Sleeve Archived** |

---

## 2. Five Permanent Quantitative Axioms Extracted from `v6 → v9`

1. **Market structure precedes signal engineering**: Clock alignments, statutory taxes (KRX 20bps stock sell tax vs 0bps domestic ETF), 1-lot granularity (`$2M–$5M` CME futures), and margin architecture dominate signal tweaks.
2. **Rejection is productive research**: Enforcing finite search budgets, cumulative trial accounting (`M=44` DSR), and irreversible DEV kill-gates preserved both capital and untouched OOS holdouts.
3. **Alpha exists only at executable price, size, and time**: `B1` (`SR +3.13` at flat 26bps → `-4.14` on live L2 `$10k` depth; `-82%` price PnL at `t+2h`) proved that pre-depth statistical significance is not economic edge.
4. **Neutrality is not a return source**: Removing directional beta (`B2`) without an identifiable counterparty transfer only pays exchange fees; `B3` survived mechanically because leveraged longs contractually pay funding.
5. **Capital efficiency must survive the entire balance sheet**: A strategy with `exSR > 3.3` and `0` liquidations (`B3`) still fails standalone institutional investment if idle-cash drag, collateral reserves, and bear-winter inactivity prevent clearing `max(6.50%, g(T-Bill) + 2.00%)`.

---

## 3. Hardened `thermo-custodian` Architecture (`feat/v9-custodian-hardening`)

This branch resolves all five practical defects identified in the independent multi-model audits while keeping `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, zero network dependencies, and zero lint suppressions:

1. **Binary / Non-UTF-8 Market Data (`open_forward_returns_binary`)**: Supports `.dbn`, `.dbn.zst`, `.f32` payloads via deterministic caller-supplied timestamp extraction while enforcing `< 2026-01-01`, `<= scope_max_date_utc`, SHA-256 hashing, and monotonic taint.
2. **2026+ Futures Maturity Columns (`DateScanPolicy::CsvObservationColumn`)**: Enforces pre-2026 ceilings strictly on observation dates and all non-maturity columns while permitting valid `2026+` contract expiry dates (`expiry >= obs_date`).
3. **Declared Domain vs. Actual File Date Enforcement**: Verifies observed `min_date..max_date` lies strictly inside the armed `DataDomainKey` (`date_start..date_end`), failing closed with monotonic taint if any file escapes its declared window.
4. **Monotonic Type Safety (`!Clone`) & Offline Receipt Hardening (`X-14 P2-1/P2-2/P2-4`)**: Removed `Clone` from `ScopedPathAuditor` and `CheckedFixedPointAccumulator`, closed the `Seal` TOCTOU window under exclusive OS lock, and enforced offline `opened_file_count > 0` + token-binding + RFC3339 ceiling checks inside `RuntimeIntegritySnapshot::check_all_clean()`.
5. **Optional Alpha-Spanning Floor (`min_spanning_t_stat: Option<f64>`, `X-14 P2-3`)**: Pure risk-premia beta mandates (`beta_trend_carry_charter()`) set `None` so negative empirical spanning `t` does not falsely retire a beta strategy, while `locked_v7_k2()` retains `Some(2.0)`.
6. **Zero-Cost (`$0`) Reference Caller**: `crates/thermo-custodian/examples/b3_free_carry_ref_caller.rs` exercises the live host probe, CSV policy scanner, checked `i128` fixed-point accumulator, and economic kill-switch engine on free 2022–2024 data.
