# Workstream #4 — One-Page `$0.00` Public-Data K0 Triage Memo (US Treasury Auction Cycle)

- **Scope Rule (`Opus 5.6 xhigh` CP12, `cw-20261226-0447-332e:3`)**: Strictly 1 page, `$0.00` spend, zero workspace/code/scoring framework. Commodity Skewness/Basis-Momentum cut as `v8` substitution (`NO_SIGNAL_OR_UNIVERSE_SUBSTITUTION`); Crypto Perp Funding cut as new asset-class/vendor/custody drift; **US Treasury Auction Supply-Cycle Pressure** is the sole candidate evaluated.
- **Reopen Gate (`CP11`/`CP12`)**: Primary peer-reviewed evidence must show **post-2016 net alpha `t >= 2.5` after carry & trend** on a low-friction non-equity instrument, with an intact non-economic counterparty mechanism.
- **Binding Verdict**: **`TREASURY_AUCTION_K0_TRIAGE_FAIL_CLOSED_AT_ZERO_USD` — ZERO SURVIVORS; PUBLIC-DATA ALPHA SEARCH CLOSED.**

---

## 1. Primary-Source Evidence (`[V]` Direct 1st-Party PDF Verification)

- **Primary Source**: Michael Fleming, Weiling Liu & Giang Nguyen (2026), *"Intraday Price Pressure and Order Flow Around U.S. Treasury Auctions"*, **Federal Reserve Bank of New York Staff Report No. 1188** (March 2026; rev. Oct 2026; DOI `10.59576/sr.1188`, `SHA-256 = 0e996bbb...1075`, sample `1991-06-25..2024-07-31`, `<= 2025-12-31`, `0` `2026+` market data; GovPX + BrokerTec + CRSP + TreasuryDirect).
- **Baseline Reference**: Dong Lou, Hongjun Yan & Jinfan Zhang (2013, *RFS* 26(10):2519–2552, DOI `10.1093/rfs/hht034`, 2011 WP verified `[V]`): documented `8.89–23.84 bps` 5-day pre-vs-post auction return gap (`1980–2008`, `SR = 1.08` gross / `1.44` in `1998–2008`), already requiring `24` round-trips/yr (`35.04 bps/yr` cash bid-ask drag, p. 16).

### A. Structural Mechanism Disintermediation (`NY Fed SR 1188`, Table A1 p. 75 & Table A7 p. 81 `[V]`)
The Lou–Yan–Zhang mechanism relied on **Primary Dealers** absorbing `64–82%` of auction supply under balance-sheet constraints. By `2024`, dealers were structurally disintermediated by direct **Investment Fund** bidding:

| Maturity | Dealer Share `2000 -> 2024` | Investment Fund Share `2000 -> 2024` | Attribution of `2007–14 -> 2015–24` Decay (Table A7) |
| :---: | :---: | :---: | :--- |
| `2Y` / `5Y` | `64.27% -> 15.02%` / `78.28% -> 16.19%` | `4.48% -> 70.90%` / `1.55% -> 71.20%` | **Investment Fund Share (+1.608 SD) explains `104.1%` (`-0.784` of `-0.753 bps`)** of the entire post-2015 intraday price-pressure decline |
| `10Y` / `30Y` | `82.15% -> 17.70%` / `69.36% -> 17.17%` | `3.86% -> 67.12%` / `23.08% -> 71.20%` | Non-dealer investment & hedge funds buy directly at auction and arbitrage the concession themselves (PDF p. 6) |

### B. Multi-Day (`10-Day`, `t-5..t+5`) Cycle Collapse in `S3: 2015–2024` (`NY Fed SR 1188`, Tables A2–A3 p. 76–77 `[V]`)
Inverted-V yield pressure `ΔY(pre) - ΔY(post)` in bps (`*p < 0.10`, `**p < 0.05`, `***p < 0.01`, Newey-West HAC):

| Segment | `2-Year` | `3-Year` | `5-Year` | `7-Year` | `10-Year` | `30-Year` | Maturities Clearing `p < 0.05` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **On-the-Run `2007–2014` (`S2`)** | `5.609***` | `4.237**` | `8.197***` | `2.163` | `4.446**` | `6.314***` | `5 / 6` |
| **On-the-Run `2015–2024` (`S3`)** | `1.525` | `-0.064` | **`2.621**`** | `1.470` | `1.174` | `1.609` | **`1 / 6`** *(5Y down -68%, `< p=0.01`)* |
| **Off-the-Run `2015–2024` (`S3`, CTD/Futures proxy)** | `1.416` | `-0.056` | `2.501*` | `1.277` | `1.042` | `1.547` | **`0 / 6` (ZERO!!)** |

### C. Intraday (`6-Hour`, `-180m..+180m`) Residual Not Retail-Viable (`NY Fed SR 1188`, Table 3 p. 57 `[V]`)
In `S3: 2015–2024`, gross midpoint-to-midpoint 6-hour price pressure fell to `0.849*** bps` (`2Y`, smaller than a single `2 × 0.78 = 1.56 bps` `ZT` taker round-trip!), `1.174**` (`3Y`), `4.422***` (`5Y`), `3.194*` (`7Y`), `5.491*` (`10Y`, down `-65%` from `15.569***`), and `14.288*` (`30Y`, only 10%-sig). Capturing intraday `5Y` (`4.42 bps` gross × `12` auctions/yr = `~53 bps/yr` gross) requires `24` intraday round-trips/yr (`48` legs) competing directly against BrokerTec/primary-dealer/HFT desks — failing both turnover/friction ceilings and `t >= 2.5` net after carry + trend.

---

## 2. Final Disposition (`#4`)
- **Result**: **KILL AT `$0.00`**. Zero workspace created, zero code written, zero Databento credits spent (`~$106.72` preserved), zero returns opened.
- **Program Closure**: With `v6` (US equity dispersion), `v7` (CME options vol carry), `v8` (COT `HP`), and `#4` (Treasury auction cycle) all failing at K0/K1/OOS, **no public-data alpha candidate survives CP11's reopen bar.**
