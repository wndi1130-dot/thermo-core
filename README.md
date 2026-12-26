# THERMO-CORE (`thermo-custodian`)

**Fail-closed Rust preregistration and anti-lookahead custodian for quantitative research — paired with a complete `$18.28` cross-market falsification archive (`v6 → v9`).**

> **What this repository proves**: Across 4 research generations (`v6` US Equities, `v7` CME/OPRA Options, `v8/#4` CME Futures & Treasury Auctions, `v9` KRX Equities/ETFs + Crypto Perps + Prediction Markets), **100% of standalone alpha candidates were empirically falsified before risking live capital or touching sealed `2025–2026` holdouts** — while keeping total paid market-data spend to **`$18.28`**. `thermo-custodian` is the safe-Rust verification engine that separates **runtime/lookahead integrity failures** (`AbortedForensicHold`) from **clean economic rejections** (`Settled { verdict: Fail, retired: true }`).

---

## Verified Engineering & Empirical Scorecard

| Dimension | Verified Result |
|---|---|
| **Safety & Hygiene** | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, **0** network crates, **0** lint suppressions |
| **Test & CI Gates** | `cargo fmt --check` PASS · `cargo clippy --all-targets -- -D warnings` 0 warnings · `cargo doc -D warnings` 0 warnings · **`46 / 46` tests PASS** |
| **Zero-Cost Reference Caller** | `cargo run --example b3_free_carry_ref_caller` — live `WindowsHostResourceProbe`, checked `i128` accumulator (`0` overflows), `2026` maturity CSV scan, clean `EconomicVerdict::Fail (CRO_CAPITAL_HURDLE)` |
| **Cross-Market Falsification** | `v6–v8` (`$18.28` Databento) + `v9` KRX 7/7 + Crypto B1/B2/B3 + Prediction Markets K0/K1 (`$0.00`) — full ledger in [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) |

---

## Quick Start

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --lib -- -D warnings
cargo test -- --test-threads=4
cargo run --example b3_free_carry_ref_caller
```

---

## Core Architecture (`crates/thermo-custodian`)

1. **Single-Shot Preregistration & Hash-Chained Ledgers (`PreregCustodian`, `AttemptHistoryLedger`, `TrialsLedger`)**:
   - Enforces `Sealed → CandidatesRegistered → SingleEvalArmed → SingleEvalReturnsTouched → Settled | AbortedForensicHold`.
   - Exclusive OS file-lock fencing (`CustodianLockGuard`) prevents dual-handle races, snapshot rollbacks, and overlapping `DataDomainKey` reuse across programs.
2. **Typed Binary & Structured CSV Date-Ceiling Enforcement (`DateScanPolicy`, `open_forward_returns_*`)**:
   - `StrictRawBytes`: fail-closed UTF-8 byte scan blocking `2026+` dates, malformed/glued dates, and dateless files.
   - `CsvObservationColumn`: validates observation dates `< 2026-01-01` & `<= scope_max_date_utc` while allowing valid `2026+` futures contract maturity columns (`expiry >= obs_date`).
   - `open_forward_returns_binary<F>`: supports binary `.dbn`/`.dbn.zst`/`.f32` payloads via deterministic timestamp extraction *(trust boundary: caller-supplied decoder must cover every record in the payload)*.
   - **Declared-vs-Actual Domain Check**: rejects any file whose observed `min_date..max_date` escapes the armed `DataDomainKey`.
3. **Non-Clone Monotonic Runtime Probes (`ScopedPathAuditor`, `CheckedFixedPointAccumulator`, `RuntimeProbeHarness`)**:
   - Deliberately `!Clone` with zero counter-reset APIs so path breaches, undated reads, and `i128` overflows are monotonically preserved into `MeasuredRuntimeProof`.
   - Offline `SettledReceipt::verify_integrity()` re-verifies `opened_file_count > 0`, 64-hex token-auditor binding, and RFC3339 date ceilings.
4. **Mandate-Separated Economic Kill-Switches (`EconomicThresholds`)**:
   - `locked_v7_k2()` enforces alpha spanning (`min_spanning_t_stat: Some(2.0)`).
   - `beta_trend_carry_charter()` sets `min_spanning_t_stat: None` so pure risk-premia beta mandates are not falsely retired on negative empirical spanning `t`.

---

## Repository Map

- [crates/thermo-custodian/src/](crates/thermo-custodian/src/) — Core library (`canonical.rs`, `custodian.rs`, `history.rs`, `incident.rs`, `probes.rs`, `error.rs`)
- [crates/thermo-custodian/tests/rank0_six_repairs_adversarial.rs](crates/thermo-custodian/tests/rank0_six_repairs_adversarial.rs) — 41 adversarial integration tests
- [crates/thermo-custodian/examples/b3_free_carry_ref_caller.rs](crates/thermo-custodian/examples/b3_free_carry_ref_caller.rs) — `$0` free-data reference caller
- [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) — Complete `v6 → v9` empirical falsification whitepaper
- [.github/workflows/ci.yml](.github/workflows/ci.yml) — Clean-checkout Windows CI acceptance workflow
- [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE) (MIT)

## Scope & Honest Limitations
- `thermo-custodian` is an **in-process Rust research-governance library**, not a kernel sandbox or proven live alpha engine.
- Clean-checkout CI acceptance is verified on Windows runners (`.github/workflows/ci.yml`); Linux/macOS host-resource probes are outside current scope (`WindowsHostResourceProbe`).
