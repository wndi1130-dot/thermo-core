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
//!   returning `Pass`, `Leak` (with exact shortest offending witness path), or `Unknown`
//!   (missing release/vintage/pretraining provenance).
//! - [`eprocess`]: Exact Ramdas–Grünwald–Vovk–Shafer (2023) 4-point grid mixture one-sided
//!   bounded supermartingale E-Process + Jensen–Kelly–Pedersen (2023) Empirical-Bayes shrinkage
//!   + combined binary RLVR reward gate `G_{j,t+1}`.

pub mod eprocess;
pub mod provenance;

pub use eprocess::{
    EProcessEvaluation, EProcessSpec, RlvrGateVerdict, evaluate_ramdas_eprocess,
    evaluate_rlvr_gate, jkp_empirical_bayes_sharpe,
};
pub use provenance::{
    BenchReport, NodeKind, PlanGraph, PlanNode, RefereeError, RefereeVerdict, WitnessHop,
    benchmark_incremental_vs_rescan, build_demo_fixtures, verify_plan_graph,
    verify_plan_graph_rescan_comparator,
};
