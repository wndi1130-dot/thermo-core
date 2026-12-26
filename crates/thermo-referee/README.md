# `thermo-referee`

Pure safe Rust (`#![forbid(unsafe_code)]`, 0 network crates) three-layer verification engine for quantitative research and financial AI agents:

1. **Static Look-Ahead & Data-Leakage Linter (`scan`)**: Pure-Rust Python & Jupyter (`.py` / `.ipynb`) scanner checking 12 look-ahead traps (`TR001`–`TR012`) at ~146k lines/s with Ruff-style human, JSON, and **SARIF v2.1.0** outputs.
2. **Compositional Point-in-Time (PiT) DAG Verifier (`check` / `bench`)**: Single-pass `O(|V| + |E|)` availability propagation with exact maximum-availability critical-path witnesses and canonical SHA-256 topology certificates (`40.58×` faster than exact per-cutoff rescan on 22,000-node rolling DAGs).
3. **Anytime-Valid Statistical RLVR Gate (`gate` / `ebh`)**: Ramdas et al. (2023) 4-point grid mixture + Waudby-Smith & Ramdas (2024, *JRSS-B*) Adaptive ONS betting supermartingale (`--method combined`), Wang & Ramdas (2022, *JRSS-B*) `e-BH` FDR control (`ebh`), and Lo (2002)-scaled JKP (2023) Empirical-Bayes Sharpe.

## CLI Quickstart

```bash
# Scan Python scripts, Jupyter notebooks, or an entire repository
thermo-referee scan path/to/backtest_repo
thermo-referee scan --format sarif --fail-on high strategy.py notebook.ipynb > referee.sarif

# Pipe a PiT DAG trace JSON over stdin
thermo-referee check plan.json --json

# Anytime-valid E-Process RLVR gate & e-BH FDR control
thermo-referee gate returns.csv --method combined --days-per-year 252
thermo-referee ebh candidate_evalues.csv --alpha 0.05

# Built-in 5 adversarial PiT demos + CPU speedup benchmark
thermo-referee demo
thermo-referee bench --days 1000 --features 20 --runs 11
```

## Library Usage (Rust)

```rust
use thermo_referee::{
    EProcessSpec, evaluate_combined_eprocess, scan_source_str, verify_plan_graph,
    build_demo_fixtures,
};

let findings = scan_source_str("demo.py", "ma = df['close'].rolling(20, center=True).mean()\n");
assert!(!findings.is_empty());

let (_title, plan) = &build_demo_fixtures()[0];
let verdict = verify_plan_graph(plan).expect("valid DAG");
let eproc = evaluate_combined_eprocess(&[0.002, -0.001, 0.003], &EProcessSpec::default());
```

## Python Package & Full Documentation

- Python wheel (bundles the native `thermo-referee` CLI binary + zero-dep `PitSession` & black-box `probe_causality` oracle): see [thermo-core releases](https://github.com/wndi1130-dot/thermo-core/releases).
- Empirical 10-year ETF benchmark (`LOOKAHEAD_ILLUSION_BENCHMARK.md`) & 4-repo real-world audit (`REAL_WORLD_REPO_AUDIT.md`): [https://github.com/wndi1130-dot/thermo-core](https://github.com/wndi1130-dot/thermo-core).
