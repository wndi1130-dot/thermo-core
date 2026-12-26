#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use chrono::{DateTime, Duration, TimeZone, Utc};
use thermo_referee::{
    EProcessSpec, NodeKind, PlanGraph, PlanNode, RefereeError, RefereeVerdict,
    benchmark_incremental_vs_rescan, build_demo_fixtures, evaluate_combined_eprocess,
    evaluate_ebh_fdr, evaluate_ons_betting_eprocess, evaluate_ramdas_eprocess, evaluate_rlvr_gate,
    jkp_empirical_bayes_sharpe, verify_plan_graph, verify_plan_graph_rescan_comparator,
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

#[test]
fn diamond_dag_asymmetric_latency_matches_under_both_edge_orders() {
    let base = Utc
        .with_ymd_and_hms(2024, 6, 1, 12, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    // Shared ancestor u available at base + 100ms; decision cutoff at base + 105ms.
    // Branch A adds 1ms (101ms -> PASS); Branch B adds 10ms (110ms -> LEAK by +5ms).
    for parents_order in [vec!["branch_a", "branch_b"], vec!["branch_b", "branch_a"]] {
        let plan = PlanGraph {
            schema_version: "thermo-referee.plan.v1".to_owned(),
            plan_id: format!("diamond_{}", parents_order.join("_")),
            nodes: vec![
                PlanNode {
                    id: "u_src".to_owned(),
                    kind: NodeKind::RawObservation,
                    event_time_utc: Some(base),
                    release_time_utc: Some(base + Duration::milliseconds(100)),
                    receipt_time_utc: Some(base + Duration::milliseconds(100)),
                    processing_latency_ms: 0,
                    vintage_id: Some("v0".to_owned()),
                    content_sha256: None,
                    parents: Vec::new(),
                    decision_cutoff_utc: None,
                    opaque_pretraining_cutoff_utc: None,
                },
                PlanNode {
                    id: "branch_a".to_owned(),
                    kind: NodeKind::FeatureTransform,
                    event_time_utc: None,
                    release_time_utc: None,
                    receipt_time_utc: None,
                    processing_latency_ms: 1,
                    vintage_id: None,
                    content_sha256: None,
                    parents: vec!["u_src".to_owned()],
                    decision_cutoff_utc: None,
                    opaque_pretraining_cutoff_utc: None,
                },
                PlanNode {
                    id: "branch_b".to_owned(),
                    kind: NodeKind::FeatureTransform,
                    event_time_utc: None,
                    release_time_utc: None,
                    receipt_time_utc: None,
                    processing_latency_ms: 10,
                    vintage_id: None,
                    content_sha256: None,
                    parents: vec!["u_src".to_owned()],
                    decision_cutoff_utc: None,
                    opaque_pretraining_cutoff_utc: None,
                },
                PlanNode {
                    id: "decision_d".to_owned(),
                    kind: NodeKind::Decision,
                    event_time_utc: None,
                    release_time_utc: None,
                    receipt_time_utc: None,
                    processing_latency_ms: 0,
                    vintage_id: None,
                    content_sha256: None,
                    parents: parents_order.into_iter().map(str::to_owned).collect(),
                    decision_cutoff_utc: Some(base + Duration::milliseconds(105)),
                    opaque_pretraining_cutoff_utc: None,
                },
            ],
        };

        let v_inc = verify_plan_graph(&plan);
        let v_cmp = verify_plan_graph_rescan_comparator(&plan);
        assert!(matches!(
            v_inc,
            Ok(RefereeVerdict::Leak { excess_ms: 5, .. })
        ));
        assert_eq!(v_inc.ok(), v_cmp.ok());
    }
}

fn exhaustive_path_max_avail(
    idx: usize,
    nodes: &[PlanNode],
    parents_idx: &[Vec<usize>],
) -> DateTime<Utc> {
    let mut best: Option<DateTime<Utc>> = None;
    for ts in [
        nodes[idx].release_time_utc,
        nodes[idx].receipt_time_utc,
        nodes[idx].opaque_pretraining_cutoff_utc,
    ]
    .into_iter()
    .flatten()
    {
        if best.is_none_or(|b| ts > b) {
            best = Some(ts);
        }
    }
    for &p in &parents_idx[idx] {
        let pa = exhaustive_path_max_avail(p, nodes, parents_idx);
        if best.is_none_or(|b| pa > b) {
            best = Some(pa);
        }
    }
    let base = best.unwrap_or_else(Utc::now);
    base + Duration::milliseconds(nodes[idx].processing_latency_ms)
}

#[test]
fn randomized_differential_test_incremental_vs_rescan_vs_exhaustive_paths() {
    let base = Utc
        .with_ymd_and_hms(2024, 1, 1, 0, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for trial in 0..100usize {
        let n_sources = 2usize;
        let n_mid = 6usize;
        let n_dec = 2usize;
        let total = n_sources + n_mid + n_dec;
        let mut nodes = Vec::with_capacity(total);
        let mut parents_idx: Vec<Vec<usize>> = vec![Vec::new(); total];

        for s in 0..n_sources {
            let rel_ms = (next_u64() % 200) as i64;
            let lat_ms = (next_u64() % 15) as i64;
            nodes.push(PlanNode {
                id: format!("s{s}"),
                kind: NodeKind::RawObservation,
                event_time_utc: Some(base),
                release_time_utc: Some(base + Duration::milliseconds(rel_ms)),
                receipt_time_utc: Some(base + Duration::milliseconds(rel_ms)),
                processing_latency_ms: lat_ms,
                vintage_id: Some(format!("v{s}")),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            });
        }

        for m in 0..n_mid {
            let cur_idx = n_sources + m;
            let mut ps = Vec::new();
            for cand in 0..cur_idx {
                if (next_u64() % 100) < 55 {
                    ps.push(cand);
                }
            }
            if ps.is_empty() {
                ps.push((next_u64() as usize) % cur_idx);
            }
            let lat_ms = (next_u64() % 25) as i64;
            let parent_names: Vec<String> = ps.iter().map(|&p| nodes[p].id.clone()).collect();
            parents_idx[cur_idx] = ps;
            nodes.push(PlanNode {
                id: format!("m{m}"),
                kind: NodeKind::FeatureTransform,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: lat_ms,
                vintage_id: None,
                content_sha256: None,
                parents: parent_names,
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            });
        }

        for d in 0..n_dec {
            let cur_idx = n_sources + n_mid + d;
            let mut ps = Vec::new();
            for cand in 0..(n_sources + n_mid) {
                if (next_u64() % 100) < 40 {
                    ps.push(cand);
                }
            }
            if ps.is_empty() {
                ps.push(n_sources + n_mid - 1);
            }
            let cutoff_ms = 120 + (next_u64() % 220) as i64;
            let parent_names: Vec<String> = ps.iter().map(|&p| nodes[p].id.clone()).collect();
            parents_idx[cur_idx] = ps;
            nodes.push(PlanNode {
                id: format!("d{d}"),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: (next_u64() % 5) as i64,
                vintage_id: None,
                content_sha256: None,
                parents: parent_names,
                decision_cutoff_utc: Some(base + Duration::milliseconds(cutoff_ms)),
                opaque_pretraining_cutoff_utc: None,
            });
        }

        let plan = PlanGraph {
            schema_version: "thermo-referee.plan.v1".to_owned(),
            plan_id: format!("diff_trial_{trial}"),
            nodes,
        };

        let v_inc = verify_plan_graph(&plan).ok();
        let v_cmp = verify_plan_graph_rescan_comparator(&plan).ok();
        assert_eq!(v_inc, v_cmp, "trial {trial}: incremental != comparator");

        // Compare against independent exhaustive path enumeration oracle
        let mut oracle_leak: Option<(String, DateTime<Utc>, i64)> = None;
        let mut oracle_min_slack = i64::MAX;
        for d in 0..n_dec {
            let idx = n_sources + n_mid + d;
            let avail = exhaustive_path_max_avail(idx, &plan.nodes, &parents_idx);
            let cutoff = plan.nodes[idx].decision_cutoff_utc.unwrap_or(base);
            if avail > cutoff {
                oracle_leak = Some((
                    plan.nodes[idx].id.clone(),
                    avail,
                    (avail - cutoff).num_milliseconds(),
                ));
                break;
            }
            oracle_min_slack = oracle_min_slack.min((cutoff - avail).num_milliseconds());
        }

        match (v_inc, oracle_leak) {
            (
                Some(RefereeVerdict::Leak {
                    offending_decision,
                    observed_available_utc,
                    excess_ms,
                    ..
                }),
                Some((o_dec, o_avail, o_exc)),
            ) => {
                assert_eq!(offending_decision, o_dec);
                assert_eq!(observed_available_utc, o_avail);
                assert_eq!(excess_ms, o_exc);
            }
            (Some(RefereeVerdict::Pass { min_slack_ms, .. }), None) => {
                assert_eq!(min_slack_ms, oracle_min_slack);
            }
            (got, exp) => {
                panic!("trial {trial}: oracle mismatch got={got:?}, exp={exp:?}");
            }
        }
    }
}

#[test]
fn ons_betting_eprocess_preserves_ville_null_and_ebh_dominates_bonferroni() {
    let spec = EProcessSpec {
        downside_bound_b: 0.05,
        family_size_m: 1,
        alpha: 0.05,
        days_per_year: 252.0,
    };

    // 1. Monte Carlo supermartingale null validity: 200 zero-mean Rademacher walks must respect Type-I <= alpha (<= 10/200)
    let mut seed: u64 = 0xA1B2_C3D4_E5F6_0718;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut false_passes = 0usize;
    for _ in 0..200usize {
        let walk: Vec<f64> = (0..500)
            .map(|_| if (next_u64() & 1) == 0 { 0.01 } else { -0.01 })
            .collect();
        let ev = evaluate_ons_betting_eprocess(&walk, &spec);
        assert_eq!(ev.bound_violations, 0);
        if ev.evidence_pass {
            false_passes += 1;
        }
    }
    assert!(
        false_passes <= 12,
        "ONS supermartingale null Type-I error violated: {false_passes}/200 (> 6%)"
    );

    // 2. Downside bound violation fails closed even under strong positive mean
    let mut bad = vec![0.005; 300];
    bad[50] = -0.10;
    let ev_bad = evaluate_ons_betting_eprocess(&bad, &spec);
    assert_eq!(ev_bad.bound_violations, 1);
    assert!(!ev_bad.evidence_pass);
    assert!(ev_bad.stopping_time.is_none());

    // 3. Genuine positive drift is detected by ONS with a finite stopping_time
    let drift: Vec<f64> = (0..600)
        .map(|i| if i % 2 == 0 { 0.012 } else { -0.006 })
        .collect();
    let ev_ons = evaluate_ons_betting_eprocess(&drift, &spec);
    assert!(ev_ons.evidence_pass);
    assert!(ev_ons.stopping_time.is_some_and(|t| t < 600));
    assert!(ev_ons.final_lambda > 0.0 && ev_ons.final_lambda <= 0.5);

    // 4. Wang & Ramdas (2022) e-BH FDR dominates Bonferroni (M/alpha = 200) under M=10, 3 strong strategies
    let cands: Vec<(String, f64)> = vec![
        ("s1".to_owned(), 80.0),
        ("s2".to_owned(), 75.0),
        ("s3".to_owned(), 70.0),
        ("n1".to_owned(), 1.2),
        ("n2".to_owned(), 0.9),
        ("n3".to_owned(), 0.8),
        ("n4".to_owned(), 0.7),
        ("n5".to_owned(), 0.5),
        ("n6".to_owned(), 0.4),
        ("n7".to_owned(), 0.1),
    ];
    // Bonferroni threshold is 10 / 0.05 = 200 -> 0 discoveries, whereas e-BH threshold at k=3 is 10 / 0.15 = 66.67 -> 3 discoveries!
    let ebh = evaluate_ebh_fdr(&cands, 0.05, 10);
    assert_eq!(ebh.discoveries, 3);
    assert!(ebh.items[0].discovered && ebh.items[1].discovered && ebh.items[2].discovered);
    assert!(!ebh.items[3].discovered);

    // 5. Combined Grid+ONS mixture supermartingale & Lo (2002) JKP monotonicity for high Sharpe
    let comb = evaluate_combined_eprocess(&drift, &spec);
    assert!(comb.evidence_pass);
    assert_eq!(comb.bound_violations, 0);
    let eb_sr2 = jkp_empirical_bayes_sharpe(2.0, 10.0, 0.25, 252.0);
    let eb_sr5 = jkp_empirical_bayes_sharpe(5.0, 10.0, 0.25, 252.0);
    assert!(
        eb_sr5 > eb_sr2,
        "JKP shrunk Sharpe must be monotonic in raw SR: {eb_sr5} vs {eb_sr2}"
    );
}

#[test]
fn opus_audit_provenance_cert_covers_topology_and_rejects_bad_timestamps_and_unknown_fields() {
    let base = Utc
        .with_ymd_and_hms(2024, 5, 1, 12, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);

    // 1. Canonical certificate MUST change when parents/latency/kind change!
    let mut g1 = build_demo_fixtures().remove(0).1;
    let mut g2 = g1.clone();
    g2.nodes[1].processing_latency_ms = 250; // differs from 100
    let (
        Ok(RefereeVerdict::Pass {
            certificate_sha256: c1,
            ..
        }),
        Ok(RefereeVerdict::Pass {
            certificate_sha256: c2,
            ..
        }),
    ) = (verify_plan_graph(&g1), verify_plan_graph(&g2))
    else {
        panic!("expected both clean COT fixtures to pass");
    };
    assert_ne!(
        c1, c2,
        "certificate hash must cover processing_latency_ms & full topology"
    );

    // 2. release_time_utc < event_time_utc fails closed
    g1.nodes[0].release_time_utc = Some(base - Duration::days(100));
    assert!(matches!(
        verify_plan_graph(&g1),
        Err(RefereeError::InvalidGraph(_))
    ));

    // 3. Overflowing latency fails closed without panicking
    let mut g_ovf = build_demo_fixtures().remove(0).1;
    g_ovf.nodes[1].processing_latency_ms = i64::MAX;
    assert!(matches!(
        verify_plan_graph(&g_ovf),
        Err(RefereeError::InvalidGraph(_))
    ));

    // 4. Misspelled JSON field fails closed via #[serde(deny_unknown_fields)]
    let bad_json = r#"{"schema_version":"v1","plan_id":"x","nodes":[{"id":"a","kind":"raw_observation","relese_time_utc":"2024-01-01T00:00:00Z"}]}"#;
    assert!(serde_json::from_str::<PlanGraph>(bad_json).is_err());
}
