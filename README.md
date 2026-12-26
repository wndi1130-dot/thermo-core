# THERMO-CORE (`thermo-referee` + `thermo-custodian`)

**Proof-carrying Point-in-Time (PiT) DAG provenance verifier, anytime-valid E-Process RLVR gate, and fail-closed preregistration custodian in pure safe Rust — paired with a `$18.28` cross-market falsification archive (`v6 → v9`).**

> **Why this repository exists**: AI agents and quant researchers can now generate plausible backtests at near-zero cost, making **independent temporal-leakage and multiple-testing rejection** the real bottleneck. Across 4 research generations (`v6` US Equities, `v7` CME/OPRA Options, `v8/#4` CME Futures & Treasury Auctions, `v9` KRX Equities/ETFs + Crypto Perps + Prediction Markets), **100% of standalone alpha candidates were empirically falsified before risking live capital or touching sealed `2025–2026` holdouts** at **`$18.28`** total paid data spend.

---

## Try It in 30 Seconds (`thermo-referee` CLI + Python Emitter)

```bash
# 1. Run 5 canonical adversarial PiT fixtures + Ramdas (2023) E-Process RLVR gate
cargo run --release -p thermo-referee -- demo

# 2. Pipe a zero-dependency Python CPI-revision backtest trace straight into the Rust CLI
#    (--mode leaky exits 2 with critical-path witness; --mode pit exits 0 with SHA-256 cert)
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode leaky | cargo run --release -p thermo-referee -- check - --json
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode pit   | cargo run --release -p thermo-referee -- check - --json

# 3. Benchmark O(|V|+|E|) incremental DAG propagation vs exact per-cutoff Rust ancestor rescan (S3)
cargo run --release -p thermo-referee -- bench --days 1000 --features 20 --runs 11
```

### Verified Engineering & Empirical Scorecard (`[V]`)

| Component | Verified Result |
|---|---|
| **Safety & Hygiene** | `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, **0** network crates, **0** lint suppressions |
| **Workspace Verification** | `cargo fmt --check` PASS · `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings · `cargo doc -D warnings` 0 warnings · **`52 / 52` tests PASS** (incl. 100-DAG exhaustive-path differential oracle) |
| **`thermo-referee` CPU Benchmark** | `22,000` nodes / `59,980` edges / `1,000` decisions (11 runs median, exact `S3` comparator): **`16.34 ms`** incremental vs **`663.32 ms`** per-cutoff Rust rescan = **`40.58×`** (`verdicts_match = true`) |
| **Zero-Cost Custodian Caller** | `cargo run -p thermo-custodian --example b3_free_carry_ref_caller` — live `WindowsHostResourceProbe`, `0` `i128` overflows, `2026` futures maturity CSV scan, clean `EconomicVerdict::Fail (CRO_CAPITAL_HURDLE)` |
| **Falsification Archive** | Complete `v6 → v9` cross-market ledger (`$18.28` paid spend, `M=44`, `0/10` standalone + `0/10` KRX Layer 2 defensive filters) in [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) |

---

## Two Crates, One Verification Stack

### 1. `crates/thermo-referee` — Standalone PiT Provenance & E-Process CLI
- **Compositional DAG Availability Propagation**:
  `a(v) = max(t_release(v), t_receipt(v), max_{u in parents(v)} a(u)) + latency(v)`
  returning **`PASS`** (with deterministic SHA-256 certificate), **`LEAK`** (with a **maximum-availability critical-path witness** across reads, lags, rolling windows, full-sample scalers, and vintage restatements), or **`UNKNOWN`** (missing release/vintage timestamps or opaque LLM pretraining cutoffs — never silently returning `PASS`).
- **Anytime-Valid Sequential E-Process & RLVR Gate**:
  Implements the **Ramdas–Grünwald–Vovk–Shafer (2023, *Statistical Science*)** 4-point grid mixture one-sided bounded supermartingale (`X_t = min(1, D_t / b)`, `Λ = {1/16, 1/4, 1/2, 1}`, Ville's inequality + family union bound `M / α`) alongside **Jensen–Kelly–Pedersen (2023, *JF*)** Empirical-Bayes Sharpe shrinkage, emitting binary RLVR reward `0` or `1`.
  *Statistical preconditions*: Anytime-valid Type-I error control (`P_0(sup_t E_t >= M/α) <= α`) holds under the conditional null `E[D_t | F_{t-1}] <= 0` and an **ex-ante** lower bound `D_t >= -b` almost surely (never tuned post hoc on the sample; any observation with `D_t < -b` or non-finite fails closed).

### 2. `crates/thermo-custodian` — Fail-Closed Preregistration & Ledger Library
- **Single-Shot Preregistration & Hash-Chained Ledgers**: `Sealed → CandidatesRegistered → SingleEvalArmed → SingleEvalReturnsTouched → Settled | AbortedForensicHold` with OS file-lock fencing and cross-program `DataDomainKey` overlap blocking.
- **Typed Binary & Structured CSV Date Scanning**: Supports UTF-8 CSV/JSON (including `DateScanPolicy::CsvObservationColumn` for futures with `2026+` maturities), declared-vs-actual domain window enforcement, and binary payloads (`.dbn`, `.f32`) via `open_forward_returns_binary<F>` *(trust boundary: caller-supplied decoder must cover every record in the payload)*.
- **Non-Clone Monotonic Runtime Probes**: `ScopedPathAuditor` and `CheckedFixedPointAccumulator` are `!Clone` with zero reset APIs.
- **Mandate-Separated Economic Kill-Switches**: `locked_v7_k2()` (`min_spanning_t_stat: Some(2.0)`) vs. `beta_trend_carry_charter()` (`min_spanning_t_stat: None`).

---

## Repository Map

- [crates/thermo-referee/](crates/thermo-referee/) — Standalone PiT DAG verifier, Ramdas E-Process CLI, 5 demo fixtures, CPU benchmark (`examples/cot_leak_trace.json`)
- [crates/thermo-custodian/](crates/thermo-custodian/) — Core preregistration custodian, 41 adversarial tests, `$0` reference caller (`examples/b3_free_carry_ref_caller.rs`)
- [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md) — Complete `v6 → v9` cross-market empirical falsification whitepaper
- [.github/workflows/ci.yml](.github/workflows/ci.yml) — Clean-checkout Windows CI acceptance workflow
- [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE) (MIT)

## Scope & Honest Limitations
- `thermo-referee` certifies temporal dependencies explicitly represented in the supplied execution DAG; opaque pretrained LLM weights without release/pretraining metadata resolve to `UNKNOWN`, not `PASS`.
- `thermo-custodian` is an in-process Rust governance library, not an OS/kernel sandbox or proven live alpha engine; Windows CI acceptance is verified via `WindowsHostResourceProbe`.
