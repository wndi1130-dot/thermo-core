#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! `thermo-referee` — Proof-Carrying Point-in-Time (PiT) Evaluation & Anytime-Valid Selection
//! for Quantitative Research and Financial AI Agents.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`,
//! zero network dependencies, zero lint suppressions).
//!
//! - [`provenance`]: Compositional DAG temporal-provenance propagation
//!   `a(v) = max(t_release(v), t_receipt(v), max_{u in parents(v)} a(u)) + latency(v)`
//!   returning `Pass`, `Leak` (with a maximum-availability critical-path witness), or `Unknown`
//!   (missing release/vintage/pretraining provenance).
//! - [`eprocess`]: Ramdas–Grünwald–Vovk–Shafer (2023) 4-point grid mixture one-sided
//!   bounded supermartingale E-Process (valid under conditional null `E[D_t | F_{t-1}] <= 0`
//!   and ex-ante known downside bound `D_t >= -b` a.s.) + Jensen–Kelly–Pedersen (2023)
//!   Empirical-Bayes shrinkage + combined binary RLVR reward gate `G_{j,t+1}`.

//! - [`scanner`]: Zero-config pure-Rust Python (`.py`) & Jupyter Notebook (`.ipynb`) static
//!   look-ahead & data-leakage linter (`TR001`–`TR012`) with Ruff-style human, JSON, and
//!   SARIF v2.1.0 (GitHub Code Scanning) output.

pub mod eprocess;
pub mod provenance;
pub mod scanner;

pub use eprocess::{
    CombinedEProcessEvaluation, EProcessEvaluation, EProcessSpec, EbhDiscovery, EbhReport,
    OnsBettingEvaluation, RlvrGateVerdict, evaluate_combined_eprocess, evaluate_ebh_fdr,
    evaluate_ons_betting_eprocess, evaluate_ramdas_eprocess, evaluate_rlvr_gate,
    jkp_empirical_bayes_sharpe,
};
pub use provenance::{
    BenchReport, NodeKind, PlanGraph, PlanNode, RefereeError, RefereeVerdict, WitnessHop,
    benchmark_incremental_vs_rescan, build_demo_fixtures, verify_plan_graph,
    verify_plan_graph_rescan_comparator,
};
pub use scanner::{
    Finding, RULES, RuleSpec, ScanReport, Severity, render_human, render_sarif, scan_ipynb_source,
    scan_path, scan_path_with_options, scan_python_source,
};
