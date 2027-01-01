<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="thermo-core. Catch the backtest bug that reads the future. Bars on a time axis split by a now line; one faint future bar sends an amber arrow back into the solid past bars." width="100%">
</picture>

# thermo-core

[![CI](https://github.com/wndi1130-dot/thermo-core/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/thermo-core/actions/workflows/ci.yml)

A backtest can look brilliant because one line quietly reads tomorrow's price. I built `thermo-referee` to catch that before you trust the result. It reads your Python scripts and Jupyter notebooks for twelve kinds of look-ahead bug and checks that every decision only used data that was already published. On top of that, a sequential statistical test lets the returns through only when they actually hold up. The CLI is written in safe Rust, and the Python wrapper has no dependencies.

[Download v0.3.0](https://github.com/wndi1130-dot/thermo-core/releases/tag/v0.3.0) · [10-year ETF benchmark](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md) · [Field audit of 4 open-source repos](docs/REAL_WORLD_REPO_AUDIT.md) · [한국어](README.ko.md)

## What it caught

I took six common look-ahead bugs and wrote each one twice as a small backtest: once with the bug, once fixed. All twelve scripts run on daily closes of 14 US ETFs from 2015 to 2024 (2,516 trading days), with 5 bps cost per unit of turnover.

| Bug (asset) | Sharpe with the bug | Sharpe after the fix | Max e-value, bug → fix |
|---|---:|---:|---|
| Same-bar close, no lag (SPY) | +8.39 | -0.74 | 10^41.42 → 1.17 |
| Centered 20-day moving average (SPY) | +2.51 | +0.23 | 10^10.30 → 1.10 |
| Back-filled missing bars (QQQ) | +2.57 | +0.00 | 10^5.67 → 1.00 |

Four of the six buggy versions passed the e-value test (threshold 20), and all four dropped to 1.17 or below once the one line was fixed. `thermo-referee scan` flagged all 6 buggy scripts and none of the 6 fixed ones. The full table and method are in [the benchmark write-up](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md).

I also ran the scanner over four public quant repos (FinRL, backtesting.py, vectorbt, quantstats). It read 113,595 lines in 778.3 ms on a Windows x86-64 release build and turned up real leaks, such as a scaler fitted on the full 2011–2022 panel before the train/test split in a FinRL demo notebook. Every finding was checked by hand; see [the field audit](docs/REAL_WORLD_REPO_AUDIT.md).

## Getting started

Prebuilt files for Linux x86-64, macOS arm64 and Windows x86-64 are on the [v0.3.0 release page](https://github.com/wndi1130-dot/thermo-core/releases/tag/v0.3.0). The Python wheel needs Python 3.10 or newer and bundles the native CLI, so you don't need Rust:

```bash
# pick the wheel for your OS from the release page, for example Linux:
pip install https://github.com/wndi1130-dot/thermo-core/releases/download/v0.3.0/thermo_referee-0.3.0-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
```

Or build the CLI with Cargo (the workspace uses Rust edition 2024):

```bash
cargo install --git https://github.com/wndi1130-dot/thermo-core --tag v0.3.0 thermo-referee
```

Scan a script, a notebook or a whole folder. Exit code 2 means a leak was found, 0 means clean. The `examples/` paths below need a clone of this repo:

```bash
thermo-referee scan examples/lookahead_illusion
thermo-referee scan examples/lookahead_illusion --format sarif > referee.sarif

# check a point-in-time trace: one leaky CPI-revision backtest, one clean
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode leaky | thermo-referee check - --json
python crates/thermo-referee/examples/emit_macro_revision_trace.py --mode pit   | thermo-referee check - --json

# built-in demo cases and a CPU benchmark
thermo-referee demo
thermo-referee bench --days 1000 --features 20 --runs 11
```

From Python:

```python
import thermo_referee

code, report = thermo_referee.scan("examples/lookahead_illusion")

# black-box check: shocks only future rows and sees whether past outputs move
probe = thermo_referee.probe_causality(my_strategy_fn, df)
assert probe.verdict == "PASS", probe.reason
```

To block leaks on every commit, add the hook to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/wndi1130-dot/thermo-core
    rev: v0.3.0
    hooks:
      - id: thermo-referee-scan
```

The benchmark write-up also has a ready GitHub Actions job that uploads SARIF to Code Scanning.

## How it works

Each step looks at something different. `scan` reads source code without running it. `probe_causality` runs your function and changes only future rows to see whether anything in the past moves. `check` takes a graph of data releases and decisions and finds any decision that used data published after its cutoff. `gate` and `ebh` run e-value tests on returns (Ramdas et al. 2023, Waudby-Smith & Ramdas 2024) and control the false discovery rate across many candidates (Wang & Ramdas 2022). The rule catalog is in [the benchmark write-up](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md#4-static-rule-catalog-tr001tr012).

The workspace also has `thermo-custodian`, a Rust library for keeping a one-shot preregistration ledger. It runs inside your process, so it isn't an OS sandbox, and it isn't a live trading engine either.

## Limits

- `scan` matches patterns inside one file and never runs Python. Aliases across functions, C extensions or outside vintage databases can slip past it, so pair it with a runtime trace (`python/thermo_pit.py` → `thermo-referee check -`).
- The `gate` guarantee only holds if returns can't fall below a lower bound `b` that you fix before looking at the data, and the expected return given the past is at most zero under the null. If a return ever breaks the bound, the test fails closed. A finite sample with no violations still doesn't prove the bound holds.
- If you probe PnL, `probe_causality` can't see same-bar execution. The static rule `TR006` catches it, or you can probe the signal before it's shifted.
- The six benchmark scripts show how leaks distort results. They are not trading strategies.

## More

- [docs/LOOKAHEAD_ILLUSION_BENCHMARK.md](docs/LOOKAHEAD_ILLUSION_BENCHMARK.md): all six traps, rule catalog, SARIF setup
- [docs/REAL_WORLD_REPO_AUDIT.md](docs/REAL_WORLD_REPO_AUDIT.md): line-by-line findings in four public repos
- [docs/PROJECT_DETAILS.md](docs/PROJECT_DETAILS.md): engineering scorecard and repository map from the earlier README
- [docs/FALSIFICATION_REPORT_V6_V9.md](docs/FALSIFICATION_REPORT_V6_V9.md): cross-market falsification report, v6 to v9
- [crates/thermo-referee/README.md](crates/thermo-referee/README.md): CLI flags and Rust library use
- [CHANGELOG.md](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).

<sub>Made by [Gwijebi](https://wndi1130-dot.github.io/).</sub>
