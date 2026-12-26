# Changelog

All notable changes to `thermo-core` (`thermo-referee` + `thermo-custodian`) are documented in this file.

## [0.3.0] — 2026-12-26 (Claude Opus Quality Hardening, Adaptive ONS E-Process, `e-BH` FDR, Black-Box Causality Oracle & 3-OS Packaging)
### Added
- **Cross-Ecosystem Packaging & 3-OS Releases (`pyproject.toml`, `.pre-commit-hooks.yaml`, `.github/workflows/release.yml`, `crates/thermo-referee/Cargo.toml`)**: Added `maturin` (`bindings = "bin"`) Python wheel packaging bundling the native `thermo-referee` binary + zero-dependency `thermo_referee` Python package (`scan`, `check_plan`, `gate_csv`, `ebh_csv`, `PitSession`, `probe_causality`, keeping `python/thermo_pit.py` as a backward-compatible shim), `pre-commit` hook (`thermo-referee-scan`), `crates.io`-ready manifest metadata, CLI `--version`/`--help` & multi-path `scan` arguments, and automated 3-OS GitHub Release builds (Linux/macOS/Windows wheels + sdist + standalone binaries + `SHA256SUMS.txt`).
- **Adaptive ONS Betting Supermartingale & Combined Mixture (`crates/thermo-referee/src/eprocess.rs`)**: Implemented Waudby-Smith & Ramdas (2024, *JRSS-B*) Online Newton Step predictable betting E-Process (`evaluate_ons_betting_eprocess`), valid equal-weight `0.5 * E_grid + 0.5 * E_ons` mixture (`evaluate_combined_eprocess`, CLI `--method combined`), and Wang & Ramdas (2022, *JRSS-B*) `e-BH` FDR control (`evaluate_ebh_fdr`, CLI `thermo-referee ebh`).
- **Black-Box Prefix-Invariance Causality Oracle (`python/thermo_pit.py::probe_causality`)**: Mutation-safe black-box $\mathcal{F}_t$-measurability verifier supporting 1D Series, 2D portfolio weight matrices, sparse event-index presence/absence shifts, NaN-adjacent cuts for sparse `bfill` leaks, multi-ticker `time_col` panels, position-independent monotone horizon shocks, and determinism + past-sensitivity checks (`PASS`/`LEAK`/`NON_DETERMINISTIC`/`INCONCLUSIVE`).
- **Cross-Cell `.ipynb` Context & Multi-Line Z-Score Taint Tracking (`crates/thermo-referee/src/scanner.rs`)**: Persists variable/guard context across notebook cells (`ScanContext`), tracks split multi-line `mu = x.mean(); sd = x.std(); z = (x - mu) / sd`, catches separate `.fit(X_all)` and `.backfill()`, skips `.ipynb_checkpoints/`, and records unreadable/non-UTF-8 files in `skipped_files` instead of aborting scans.

### Fixed (Claude Opus 4.6 Independent Quality Audit)
- **Fail-Closed `gate` & `ebh` CSV/CLI Parsing (`main.rs`)**: Rejects headerless multi-column indexed CSVs (`0,0.01`, `20240102,0.01`), unknown/malformed flags, and unparseable rows fail-closed (exit 1); adds explicit `--ret-col`, `--bench-col`, `--alpha`, and `--family-size` validation.
- **Canonical Full-Topology Certificate & Strict Graph Validation (`provenance.rs`)**: `sha256_certificate` now hashes the full canonical `PlanGraph` (including `parents`, `kind`, latency, `event_time`, pretraining cutoff, and `content_sha256`); added `#[serde(deny_unknown_fields)]`, `release_time < event_time` rejection, `PretrainedModel` dual timestamp requirement, and overflow-safe latency addition.
- **Lo (2002) Per-Period JKP Variance Scaling (`eprocess.rs`)**: Fixed `jkp_empirical_bayes_sharpe` to divide `sr_hat^2` by `days_per_year` so shrunk Sharpe stays monotonic at high raw Sharpes.
- **Scanner Heuristic Tightening (`scanner.rs`)**: Removed file-wide `chrono_split_seen` mute latch, closed `fit_transform(pd.concat([X_train, X_test]))` bypass, restricted `TR006` shift suppression strictly to the signal operand (`signal * returns.shift(1)` now caught; `signal * returns.shift(-1)` allowed), preserved `lagged_vars` across `.fillna()`/`.clip()`/`.astype()`, and exempted `groupby().transform(qcut)` and positional list `pd.cut(x, [0, 10, 20])`.

## [0.2.2] — 2026-12-26 (Real-World 4-Repo Field Audit & Production Scanner Hardening)
### Added
- **Real-World Open-Source Field Audit (`docs/REAL_WORLD_REPO_AUDIT.md`)**: Audited `234` non-test files (`113,595` lines, `778.3 ms` total / `~146k lines/s`) across `AI4Finance-Foundation/FinRL`, `kernc/backtesting.py`, `polakowo/vectorbt`, and `ranaroussi/quantstats`, confirming genuine real-world look-ahead leaks in official demo notebooks and library utilities.
- **`--include-tests` CLI flag & `scan_path_with_options` API**: Skips unit test suites (`tests/`, `unit_tests/`, `test_*.py`, `*_test.py`) by default and rejects unknown/malformed CLI flags cleanly.

### Fixed
- **Field-Audit False-Positive Hardening (`-71.7%` total noise reduction across 4 external repos, `-92.2%` on `vectorbt`)**: Exempted PyTorch PPO RL minibatch `advantages` normalization (`dim=`), explicit fixed-bin `pd.cut(..., bins=...)`, transposed `.T.rank(pct=True)`, `def` signature defaults for `TR011`, and `Config(...)` mappings for `TR004`, with dedicated regression tests in `crates/thermo-referee/tests/adversarial_scanner.rs`.

## [0.2.1] — 2026-12-26 (Static Leakage Linter, 10-Year Real-Data Benchmark & 3-OS CI)
### Added
- **Zero-Config Rust Static Look-Ahead & Data-Leakage Linter (`thermo-referee scan`)**: Pure-Rust Python lexer + logical-statement analyzer + Jupyter Notebook (`.ipynb`) cell parser with 12 financial/ML rules (`TR001`–`TR012`), inline suppressions (`# thermo-referee: ignore TRxxx` / `# noqa: TRxxx`), Ruff-style terminal diagnostics, JSON output, and **SARIF v2.1.0** for direct GitHub Code Scanning PR annotations (`--fail-on critical|high|medium`).
- **Single-File Zero-Dependency Python PiT Runtime Hook (`python/thermo_pit.py`)**: `PitSession` helper piping live release/vintage DAG traces straight into `thermo-referee check - --json`.
- **10-Year Real-Data Empirical Proof (`docs/LOOKAHEAD_ILLUSION_BENCHMARK.md` + `examples/lookahead_illusion/`)**: 6 paired (`leaky` vs `pit`) runnable strategies evaluated across 14 real US ETFs (`2015–2024`, `2,516` trading days, `5 bps` cost), demonstrating that 4 of 6 single-line look-ahead bugs bypass Ramdas (2023) `MaxE >= 20` (up to `2.86×10²⁵`, Sharpe `+8.38`) while fixing the bug collapses all `6/6` to noise (`MaxE ≤ 1.27`), with `100%` scanner recall and `0%` false positives.
- **Cross-Platform GitHub Actions Matrix**: Added `ubuntu-latest`, `macos-latest`, and `windows-latest` CI verification for `thermo-referee` + `--days-per-year` option in `thermo-referee gate`.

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
