# THERMO-CORE (`thermo-custodian`)

**Fail-closed Rust Preregistration & Anti-Lookahead Custodian** for quantitative research (`v6 → v9`).

## Why This Exists
Most quantitative backtests fail silently due to lookahead leakage, multiple-testing creep, snapshot rollbacks, or unscanned return files. `thermo-custodian` enforces single-shot preregistration, hash-chained attempt/trial ledgers, exclusive OS file-lock fencing, byte-level date-ceiling scanning, monotonic taint tracking, and strict separation between **runtime integrity failures** (`AbortedForensicHold`) and **economic kill-switch rejections** (`Settled { verdict: Fail, retired: true }`).

- **Zero `unsafe`**, **zero `.unwrap()` / `.expect()`**, **zero network dependencies**, **zero lint suppressions** (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`).
- **Master Empirical Falsification Record**: See [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) for the complete `v6 → v9` cross-market audit ledger (`$18.28` total data spend, `0` live capital risked, `100%` sealed holdouts preserved).

## Quick Start (`$0` Free-Data Reference Caller)

```powershell
cargo clippy --all-targets -- -D warnings
cargo test -- --test-threads=4
cargo run --example b3_free_carry_ref_caller
```

## Key Capabilities (`feat/v9-custodian-hardening`)
- **Hash-Chained Ledgers**: `AttemptHistoryLedger` + `TrialsLedger` with exclusive OS lock guards and cross-program `DataDomainKey` overlap blocking.
- **Typed Binary & Structured CSV Date Scanning**: Supports both UTF-8 CSV/JSON (including `DateScanPolicy::CsvObservationColumn` for futures with `2026+` contract maturities) and binary market-data payloads (`.dbn`, `.f32`) via `open_forward_returns_binary` *(trust boundary: binary timestamp extraction relies on the caller-supplied deterministic decoder covering every record in the payload)*.
- **Windows CI Acceptance**: See [.github/workflows/ci.yml](.github/workflows/ci.yml) for clean-checkout `fmt`, `clippy --all-targets`, `clippy --lib`, `rustdoc`, 46-test suite, and `EconomicVerdict::Fail (CRO_CAPITAL_HURDLE)` acceptance verification.
- **Declared-vs-Actual Domain Enforcement**: Rejects any return file whose observed `min_date..max_date` escapes the preregistered `DataDomainKey`.
- **Non-Clone Monotonic Probes**: `ScopedPathAuditor` and `CheckedFixedPointAccumulator` cannot be cloned or reset after taint/overflow.
- **Separated Economic Mandates**: `EconomicThresholds::locked_v7_k2()` (alpha mandate with `min_spanning_t_stat: Some(2.0)`) vs. `EconomicThresholds::beta_trend_carry_charter()` (beta mandate with `min_spanning_t_stat: None`).
