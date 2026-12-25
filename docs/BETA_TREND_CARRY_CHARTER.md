# Workstream #3 — Plain Multi-Asset Trend & Carry Charter (Risk-Premia Beta)

> **MANDATORY GOAL SEPARATION (CP12)**: *"The alpha objective was not met in v6–v8. This is a different product: risk-premia beta. It can never be relabelled alpha."*

- **Status**: **USER SIGNED OFF (2026-12-26 KST) — PAID DATA & RETURNS ACCESS REMAIN SEPARATELY GATED** (`$0.00` spent; zero code, zero `.json` twin, zero backtester, zero returns opened).
- **Hard Stop Rule (CP12)**: Neither `#2` (Custodian fork-and-patch) nor any paid data purchase / returns evaluation begins unless you explicitly sign this charter (and even then, paid spend and returns access each require separate explicit approval).

---

## 1. Realistic Return Expectation & Risk Budget (Honest Beta Baseline)
- **Target Volatility**: `10%` annualized portfolio NAV volatility (vol-targeted monthly).
- **Expected Net Sharpe Ratio**: **`0.30 – 0.50`** (`~3% – 5%/yr` excess return over T-bills, **NOT** hedge-fund alpha `SR > 1.5`).
- **Expected Drawdowns**: Multi-year flat/negative periods (`3–5` years) and peak-to-trough drawdowns of **`20% – 30%`** are normal for trend+carry beta and explicitly accepted.
- **Why a Backtest Cannot Validate This Mandate**: At `SR = 0.40` over `15.5` years (`2010–2025`), expected `t ≈ 1.57` (`< 2.0`). Any future historical simulation is strictly an **implementation, bug, and friction-drag check** — NOT statistical proof of alpha.

## 2. Why Not Simply Buy an Existing Managed-Futures / Trend-Carry Fund?
Before building or trading this personally, evaluate the honest **Build vs Buy** threshold:
- **Existing Liquid Funds**: Managed-futures / trend ETFs (e.g., `DBMF` ~`0.85%/yr`, `KMLM` ~`0.90%/yr`, `CTA` ~`0.78%/yr`) provide institutional futures roll execution, margin management, and tax/operational simplicity for `~80–90 bps/yr` all-in fee.
- **Self-Execution Break-Even**: Building and running personal CME futures execution requires minimum account margin (`~$100k+` even with micro/mini sizing for 20+ contracts), clearing/data fees (`$500–$2,000/yr`), roll maintenance, and engineering time. **Below `~$250k–$500k` deployable capital, buying a low-cost liquid trend/carry ETF is strictly cheaper and lower operational risk than self-execution.** Self-building is justified ONLY if (a) deployable capital exceeds the fee break-even, (b) you specifically want custom zero-equity/carry tilts unavailable in ETFs, or (c) your primary goal is personal systematic engineering mastery.

## 3. Canonical Zero-Fitting Strategy Specification (CP12 Lean Cut)
- **Universe (`100%` Non-Equity, CME `GLBX.MDP3` Only)**:
  - **Excluded Permanently**: ALL equity indices (`ES, NQ, MES, RTY`, etc. — respecting `P0-8` and avoiding label-check leakage) AND non-US sovereign rates (`Bund/Gilt/JGB` — data not owned).
  - **Included Sectors (26 CME Futures)**:
    - *Commodities (16)*: `CL, NG, RB, HO, GC, SI, HG, PL, PA, ZC, ZS, ZW, ZM, ZL, LE, HE`
    - *US Sovereign Rates (4)*: `ZT, ZF, ZN, ZB`
    - *G10 FX Futures (6)*: `6E, 6J, 6B, 6A, 6C, 6S`
  - **Mandatory Disclosures (`CP12`)**:
    1. *Prior Data Touch*: `THERMO-WORLD v6` previously used `GLBX.MDP3` commodity carry returns as benchmarks; a fresh custodian ledger would appear clean, so prior exposure is formally disclosed here.
    2. *Data Ownership*: We do **NOT** currently own historical CME FX or US Rates futures OHLCV files (`~$106.72` Databento credit remains unspent; exact daily `ohlcv-1d` cost quote required before any purchase).
- **Signals (Strictly 2 Rules — ZERO `3m`/`1m`, ZERO ML, ZERO Optimizer)**:
  1. **Trend (`50%` risk weight)**: `12-month` time-series momentum (`sign(r_{t-12m..t})`, continuous or binary capped at `±1`).
  2. **Carry (`50%` risk weight)**: Annualized front-vs-next futures roll yield (`(F_1 - F_2) / (F_2 · Δτ)`), cross-sectionally / time-series scaled per sector.
- **Portfolio Construction & Cadence**: Inverse-volatility (`1 / σ_{60d}`) weighting across instruments, scaled to `10%` annualized NAV vol, **monthly rebalance** (`signal at close t, execute at t+1` — no PIT macro release ledger needed because signals use exchange settlement prices only).
- **Single Reconciled Friction Cap (`CP12`)**:
  - **Hard Cap**: **`<= 50 bps/yr` of `10%`-vol NAV (`<= 0.05` Sharpe drag)** across BOTH signal turnover AND calendar rolls.
  - **Fail-Closed Rule**: If empirical futures quotes show commodity carry turnover (~`0.80/mo` per Fan et al. + monthly energy rolls -> `~26 bps` at `2.8 bps` RT vs `~54 bps` at `8.6 bps` RT) breaches `50 bps/yr` NAV, **the mandate FAILS rather than tuning horizons or dropping instruments**.

## 4. Governance & Custodian Prerequisites (Before Any Future Returns Run)
1. **Sign-Off Gate**: User explicitly signs this charter (`#3`) OR rejects it (if rejected, **skip `#2` completely** unless `#2` is wanted purely as standalone reusable infra).
2. **Custodian Fixes (`#2`)**: Fork `thermo-v7-custodian` -> retarget paths -> fix `P1-A` (mark-time under lock + private ledger path) -> fix `P1-B` (auditor bound to token `history_entry_sha256`, delete `open_read`) -> make `ADMM` fields optional (`probes.rs:1004`) -> set beta-appropriate thresholds (replacing `v7`'s `SR >= 0.75` default) -> note hard `2025-12-31` ceiling (any `2027+` live/paper trial requires separate ceiling approval).
3. **Separate Approvals**: Paid Databento quote approval AND returns-touch approval remain strictly separate from signing this charter.
