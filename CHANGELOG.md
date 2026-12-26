# Changelog

All notable changes to `thermo-core` (`thermo-custodian`) are documented in this file.

## [0.2.0] — 2026-12-26 (`feat/v9-custodian-hardening`)
### Fixed
- **Binary / Non-UTF-8 Market Data (`open_forward_returns_binary`)**: Added typed binary timestamp validation (`validate_binary_extracted_timestamps`, `ScopedPathAuditor::read_binary_dated_bytes`, `PreregCustodian::open_forward_returns_binary`) so `.dbn` / `.dbn.zst` / `.f32` payloads validate record timestamps against `< 2026-01-01`, `scope_max_date_utc`, and `DataDomainKey` without UTF-8 rejection.
- **2026+ Futures Contract Maturity Columns (`DateScanPolicy::CsvObservationColumn`)**: Permits `2026+` contract expiry dates strictly inside designated maturity columns (`expiry >= obs_date`) while continuing fail-closed scanning on observation dates and all non-maturity columns.
- **Declared `DataDomainKey` vs. Actual File Date Window**: Added `DataDomainKey::date_start_naive()` and `verify_observed_dates_within_declared_domain()` so files escaping `date_start..date_end` fail closed and monotonically taint the auditor.
- **Monotonic `!Clone` & Offline Receipt Hardening (`X-14 P2-1/P2-2/P2-4`)**: Removed `Clone` from `ScopedPathAuditor` and `CheckedFixedPointAccumulator`, enforced `ensure_no_prior_touch_or_retirement` on `Seal` under exclusive OS lock, and added offline `opened_file_count > 0`, token-binding SHA-256, and RFC3339 ceiling checks inside `RuntimeIntegritySnapshot::check_all_clean()`.
- **Optional Alpha-Spanning Floor (`X-14 P2-3`)**: Changed `EconomicThresholds::min_spanning_t_stat` to `Option<f64>` (`Some(2.0)` for `locked_v7_k2()`, `None` for `beta_trend_carry_charter()`), eliminating false retirements on negative empirical spanning `t` for pure risk-premia beta mandates.

### Added
- **`thermo-referee` crate & standalone CLI (`crates/thermo-referee`)**: CPU-only deterministic Point-in-Time (PiT) DAG provenance verifier (`PASS` / `LEAK` with maximum-availability critical-path witness / `UNKNOWN`), Ramdas–Grünwald–Vovk–Shafer (2023) 4-point grid mixture one-sided bounded supermartingale E-Process + JKP (2023) Empirical-Bayes RLVR gate, stdin pipe support (`check -`), zero-dependency Python CPI-revision trace emitter (`examples/emit_macro_revision_trace.py`), 5 built-in adversarial demo fixtures, 100-DAG randomized exhaustive-path differential tests, and pure-Rust CPU benchmark (`40.58×` speedup on `22,000`-node / `1,000`-decision rolling DAGs vs exact per-cutoff post-order rescan comparator `S3`).
- Portable CI-safe test paths (`workspace_root()` via `CARGO_MANIFEST_DIR`, `scratch_root()` via `std::env::temp_dir()`) in `crates/thermo-custodian/tests/rank0_six_repairs_adversarial.rs`.
- Zero-cost (`$0`) free-data reference caller: `crates/thermo-custodian/examples/b3_free_carry_ref_caller.rs`.
- Complete `v6 → v9` cross-market empirical falsification whitepaper: `docs/FALSIFICATION_REPORT_V6_V9.md`.
- Clean-checkout Windows CI acceptance workflow: `.github/workflows/ci.yml`.
- MIT `LICENSE` matching `Cargo.toml` metadata.

## [0.1.0] — 2026-12-25 (`20eda6e`, archived tag `archive/v20eda6e-pre-hardening`)
- Initial `thermo-custodian` release with Six Structural Harness Repairs, `P1-A` mark-time lock guard, `P1-B` auditor-token binding, optional ADMM, and 45 adversarial/unit tests.
