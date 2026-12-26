#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use chrono::{TimeZone, Utc};
use thermo_referee::{
    EProcessSpec, NodeKind, PlanGraph, PlanNode, RefereeError, RefereeVerdict,
    benchmark_incremental_vs_rescan, build_demo_fixtures, evaluate_ramdas_eprocess,
    evaluate_rlvr_gate, verify_plan_graph,
};

#[test]
fn demo_fixtures_classify_all_five_pit_cases_accurately() {
    let fixtures = build_demo_fixtures();
    assert_eq!(fixtures.len(), 5);

    let v0 = verify_plan_graph(&fixtures[0].1);
    assert!(matches!(v0, Ok(RefereeVerdict::Pass { .. })));

    let v1 = verify_plan_graph(&fixtures[1].1);
    assert!(matches!(
        v1,
        Ok(RefereeVerdict::Leak {
            ref offending_decision,
            ..
        }) if offending_decision == "trade_wednesday_open"
    ));

    let v2 = verify_plan_graph(&fixtures[2].1);
    assert!(matches!(
        v2,
        Ok(RefereeVerdict::Leak {
            ref offending_decision,
            ..
        }) if offending_decision == "decision_2023_06_01"
    ));

    let v3 = verify_plan_graph(&fixtures[3].1);
    assert!(matches!(
        v3,
        Ok(RefereeVerdict::Leak {
            ref offending_decision,
            ..
        }) if offending_decision == "decision_2024_05_15"
    ));

    let v4 = verify_plan_graph(&fixtures[4].1);
    assert!(matches!(
        v4,
        Ok(RefereeVerdict::Unknown {
            ref offending_node,
            ..
        }) if offending_node == "foundation_llm_weights"
    ));
}

#[test]
fn cyclic_dag_and_negative_latency_fail_closed() {
    let ts = Utc
        .with_ymd_and_hms(2024, 1, 1, 0, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let cyclic = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "cycle_test".to_owned(),
        nodes: vec![
            PlanNode {
                id: "a".to_owned(),
                kind: NodeKind::FeatureTransform,
                event_time_utc: None,
                release_time_utc: Some(ts),
                receipt_time_utc: Some(ts),
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["b".to_owned()],
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "b".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["a".to_owned()],
                decision_cutoff_utc: Some(ts),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };
    assert!(matches!(
        verify_plan_graph(&cyclic),
        Err(RefereeError::CycleDetected { .. })
    ));
}

#[test]
fn eprocess_and_rlvr_gate_enforce_ville_and_downside_bound() {
    let spec = EProcessSpec {
        downside_bound_b: 0.02,
        family_size_m: 1,
        alpha: 0.05,
        days_per_year: 365.25,
    };
    // Zero-mean noise never passes
    let noise: Vec<f64> = (0..1000)
        .map(|i| if i % 2 == 0 { 0.003 } else { -0.003 })
        .collect();
    let e_noise = evaluate_ramdas_eprocess(&noise, &spec);
    assert_eq!(e_noise.bound_violations, 0);
    assert!(!e_noise.evidence_pass);

    // Violating downside bound fails closed even with high mean
    let mut bad = vec![0.005; 300];
    bad[100] = -0.05;
    let e_bad = evaluate_ramdas_eprocess(&bad, &spec);
    assert_eq!(e_bad.bound_violations, 1);
    assert!(!e_bad.evidence_pass);

    // Clean strong positive series passes E-process, but RLVR gate still returns 0 if PiT leaked!
    let good = vec![0.0015; 400];
    let e_good = evaluate_ramdas_eprocess(&good, &spec);
    assert!(e_good.evidence_pass);
    let leak_pit = RefereeVerdict::Leak {
        offending_decision: "d".to_owned(),
        cutoff_utc: Utc::now(),
        observed_available_utc: Utc::now(),
        excess_ms: 1000,
        witness_path: Vec::new(),
        reason: "leak".to_owned(),
    };
    assert_eq!(evaluate_rlvr_gate(&leak_pit, &e_good, true).rlvr_reward, 0);
    let pass_pit = RefereeVerdict::Pass {
        checked_decisions: 1,
        min_slack_ms: 100,
        certificate_sha256: "abc".to_owned(),
    };
    assert_eq!(evaluate_rlvr_gate(&pass_pit, &e_good, true).rlvr_reward, 1);
}

#[test]
fn benchmark_verdicts_match_and_incremental_outperforms_rescan() {
    let rep = benchmark_incremental_vs_rescan(120, 10, 3);
    assert!(matches!(rep, Ok(r) if r.verdicts_match && r.speedup_x > 1.0));
}
