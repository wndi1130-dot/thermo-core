use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RefereeError {
    #[error("invalid plan graph: {0}")]
    InvalidGraph(String),
    #[error("missing parent node '{parent}' referenced by '{child}'")]
    MissingParent { child: String, parent: String },
    #[error("cyclic dependency detected in plan graph involving {remaining} nodes")]
    CycleDetected { remaining: usize },
    #[error("serialization error: {0}")]
    Serde(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    RawObservation,
    VintageRevision,
    FeatureTransform,
    RollingWindow,
    Normalization,
    ModelCache,
    PretrainedModel,
    Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNode {
    pub id: String,
    pub kind: NodeKind,
    #[serde(default)]
    pub event_time_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub release_time_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub receipt_time_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub processing_latency_ms: i64,
    #[serde(default)]
    pub vintage_id: Option<String>,
    #[serde(default)]
    pub content_sha256: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub decision_cutoff_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub opaque_pretraining_cutoff_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanGraph {
    pub schema_version: String,
    pub plan_id: String,
    pub nodes: Vec<PlanNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessHop {
    pub node_id: String,
    pub kind: NodeKind,
    pub available_utc: Option<DateTime<Utc>>,
    pub vintage_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "UPPERCASE")]
pub enum RefereeVerdict {
    Pass {
        checked_decisions: usize,
        min_slack_ms: i64,
        certificate_sha256: String,
    },
    Leak {
        offending_decision: String,
        cutoff_utc: DateTime<Utc>,
        observed_available_utc: DateTime<Utc>,
        excess_ms: i64,
        witness_path: Vec<WitnessHop>,
        reason: String,
    },
    Unknown {
        offending_node: String,
        witness_path: Vec<WitnessHop>,
        reason: String,
    },
}

#[derive(Debug, Clone)]
enum NodeAvail {
    Known {
        avail: DateTime<Utc>,
        critical_parent: Option<usize>,
    },
    Unknown {
        root_node: usize,
        reason: String,
        via_parent: Option<usize>,
    },
}

/// Canonical, field-tagged SHA-256 certificate covering the ENTIRE graph topology, node kinds,
/// all timestamps, latencies, vintages, content hashes, parent edges, and decision cutoffs.
fn sha256_certificate(plan: &PlanGraph, checked_decisions: usize, min_slack_ms: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"thermo-referee.cert.v2|");
    hasher.update(checked_decisions.to_le_bytes());
    hasher.update(b"|");
    hasher.update(min_slack_ms.to_le_bytes());
    hasher.update(b"|");
    if let Ok(canon) = serde_json::to_vec(plan) {
        hasher.update((canon.len() as u64).to_le_bytes());
        hasher.update(b"|");
        hasher.update(canon);
    }
    hex::encode(hasher.finalize())
}

fn build_witness_known(
    start_idx: usize,
    nodes: &[PlanNode],
    states: &[Option<NodeAvail>],
) -> Vec<WitnessHop> {
    let mut path = Vec::new();
    let mut cur = Some(start_idx);
    let mut guard = 0usize;
    while let Some(idx) = cur {
        if guard > nodes.len() {
            break;
        }
        guard += 1;
        let avail_utc = match &states[idx] {
            Some(NodeAvail::Known { avail, .. }) => Some(*avail),
            _ => None,
        };
        path.push(WitnessHop {
            node_id: nodes[idx].id.clone(),
            kind: nodes[idx].kind,
            available_utc: avail_utc,
            vintage_id: nodes[idx].vintage_id.clone(),
        });
        cur = match &states[idx] {
            Some(NodeAvail::Known {
                critical_parent, ..
            }) => *critical_parent,
            _ => None,
        };
    }
    path
}

fn build_witness_unknown(
    start_idx: usize,
    nodes: &[PlanNode],
    states: &[Option<NodeAvail>],
) -> Vec<WitnessHop> {
    let mut path = Vec::new();
    let mut cur = Some(start_idx);
    let mut guard = 0usize;
    while let Some(idx) = cur {
        if guard > nodes.len() {
            break;
        }
        guard += 1;
        path.push(WitnessHop {
            node_id: nodes[idx].id.clone(),
            kind: nodes[idx].kind,
            available_utc: None,
            vintage_id: nodes[idx].vintage_id.clone(),
        });
        cur = match &states[idx] {
            Some(NodeAvail::Unknown { via_parent, .. }) => *via_parent,
            _ => None,
        };
    }
    path
}

fn evaluate_single_node(
    idx: usize,
    node: &PlanNode,
    parent_indices: &[usize],
    states: &[Option<NodeAvail>],
) -> Result<NodeAvail, RefereeError> {
    if node.processing_latency_ms < 0 {
        return Err(RefereeError::InvalidGraph(format!(
            "node '{}' has negative processing_latency_ms ({})",
            node.id, node.processing_latency_ms
        )));
    }
    if let (Some(ev), Some(rel)) = (node.event_time_utc, node.release_time_utc)
        && rel < ev
    {
        return Err(RefereeError::InvalidGraph(format!(
            "node '{}' has release_time_utc ({}) earlier than event_time_utc ({})",
            node.id,
            rel.to_rfc3339(),
            ev.to_rfc3339()
        )));
    }

    // 1. Propagate any unknown upstream provenance first.
    for &p in parent_indices {
        if let Some(NodeAvail::Unknown {
            root_node, reason, ..
        }) = &states[p]
        {
            return Ok(NodeAvail::Unknown {
                root_node: *root_node,
                reason: reason.clone(),
                via_parent: Some(p),
            });
        }
    }

    // 2. Check node-local provenance completeness requirements.
    match node.kind {
        NodeKind::RawObservation | NodeKind::VintageRevision => {
            if node.release_time_utc.is_none() && node.receipt_time_utc.is_none() {
                return Ok(NodeAvail::Unknown {
                    root_node: idx,
                    reason: format!(
                        "source node '{}' missing both release_time_utc and receipt_time_utc",
                        node.id
                    ),
                    via_parent: None,
                });
            }
            if node.kind == NodeKind::VintageRevision && node.vintage_id.is_none() {
                return Ok(NodeAvail::Unknown {
                    root_node: idx,
                    reason: format!("vintage node '{}' missing vintage_id metadata", node.id),
                    via_parent: None,
                });
            }
        }
        NodeKind::PretrainedModel => {
            if node.release_time_utc.is_none() || node.opaque_pretraining_cutoff_utc.is_none() {
                return Ok(NodeAvail::Unknown {
                    root_node: idx,
                    reason: format!(
                        "pretrained model '{}' requires both release_time_utc and opaque_pretraining_cutoff_utc to certify PiT",
                        node.id
                    ),
                    via_parent: None,
                });
            }
        }
        NodeKind::Decision => {
            if node.decision_cutoff_utc.is_none() {
                return Err(RefereeError::InvalidGraph(format!(
                    "decision node '{}' missing decision_cutoff_utc",
                    node.id
                )));
            }
            if parent_indices.is_empty()
                && node.release_time_utc.is_none()
                && node.receipt_time_utc.is_none()
            {
                return Ok(NodeAvail::Unknown {
                    root_node: idx,
                    reason: format!(
                        "decision node '{}' has zero parents and no provenance timestamp",
                        node.id
                    ),
                    via_parent: None,
                });
            }
        }
        NodeKind::FeatureTransform
        | NodeKind::RollingWindow
        | NodeKind::Normalization
        | NodeKind::ModelCache => {
            if parent_indices.is_empty()
                && node.release_time_utc.is_none()
                && node.receipt_time_utc.is_none()
            {
                return Ok(NodeAvail::Unknown {
                    root_node: idx,
                    reason: format!(
                        "transform node '{}' has zero parents and no release/receipt provenance",
                        node.id
                    ),
                    via_parent: None,
                });
            }
        }
    }

    // 3. Compute exact compositional availability:
    //    a(v) = max(t_release(v), t_receipt(v), t_pretrain(v), max_{u in parents(v)} a(u)) + latency(v)
    let mut best_ts: Option<DateTime<Utc>> = None;
    let mut crit_parent: Option<usize> = None;

    for own_ts in [
        node.release_time_utc,
        node.receipt_time_utc,
        node.opaque_pretraining_cutoff_utc,
    ]
    .into_iter()
    .flatten()
    {
        if best_ts.is_none_or(|b| own_ts > b) {
            best_ts = Some(own_ts);
            crit_parent = None;
        }
    }

    for &p in parent_indices {
        if let Some(NodeAvail::Known { avail, .. }) = &states[p]
            && best_ts.is_none_or(|b| *avail > b)
        {
            best_ts = Some(*avail);
            crit_parent = Some(p);
        }
    }

    let Some(base_ts) = best_ts else {
        return Ok(NodeAvail::Unknown {
            root_node: idx,
            reason: format!("node '{}' resolved to no availability timestamp", node.id),
            via_parent: None,
        });
    };

    let Some(lat_dur) = Duration::try_milliseconds(node.processing_latency_ms) else {
        return Err(RefereeError::InvalidGraph(format!(
            "node '{}' processing_latency_ms ({}) overflows chrono::Duration",
            node.id, node.processing_latency_ms
        )));
    };
    let Some(avail) = base_ts.checked_add_signed(lat_dur) else {
        return Err(RefereeError::InvalidGraph(format!(
            "node '{}' timestamp + processing_latency_ms overflows DateTime<Utc>",
            node.id
        )));
    };
    Ok(NodeAvail::Known {
        avail,
        critical_parent: crit_parent,
    })
}

/// Primary `thermo-referee` single-pass incremental DAG temporal-provenance verifier (`O(|V| + |E|)`).
pub fn verify_plan_graph(plan: &PlanGraph) -> Result<RefereeVerdict, RefereeError> {
    let n = plan.nodes.len();
    if n == 0 {
        return Err(RefereeError::InvalidGraph(
            "plan graph contains zero nodes".to_owned(),
        ));
    }

    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (i, node) in plan.nodes.iter().enumerate() {
        if id_to_idx.insert(node.id.as_str(), i).is_some() {
            return Err(RefereeError::InvalidGraph(format!(
                "duplicate node id '{}'",
                node.id
            )));
        }
    }

    let mut parents_idx: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree = vec![0usize; n];

    for (i, node) in plan.nodes.iter().enumerate() {
        for p_id in &node.parents {
            let Some(&p_i) = id_to_idx.get(p_id.as_str()) else {
                return Err(RefereeError::MissingParent {
                    child: node.id.clone(),
                    parent: p_id.clone(),
                });
            };
            parents_idx[i].push(p_i);
            children[p_i].push(i);
            indegree[i] = indegree[i].saturating_add(1);
        }
    }

    // Kahn topological ordering — fails closed on any cycle.
    let mut queue: VecDeque<usize> = VecDeque::new();
    for (i, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(i);
        }
    }
    let mut topo = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        topo.push(u);
        for &ch in &children[u] {
            indegree[ch] = indegree[ch].saturating_sub(1);
            if indegree[ch] == 0 {
                queue.push_back(ch);
            }
        }
    }
    if topo.len() != n {
        return Err(RefereeError::CycleDetected {
            remaining: n.saturating_sub(topo.len()),
        });
    }

    let mut states: Vec<Option<NodeAvail>> = vec![None; n];
    for &idx in &topo {
        let st = evaluate_single_node(idx, &plan.nodes[idx], &parents_idx[idx], &states)?;
        states[idx] = Some(st);
    }

    // Certify every Decision node deterministically in input order:
    // Priority: LEAK > UNKNOWN > PASS (never mask a verified leak behind an unknown elsewhere).
    let mut checked_decisions = 0usize;
    let mut min_slack_ms = i64::MAX;
    let mut first_unknown: Option<RefereeVerdict> = None;

    for (i, node) in plan.nodes.iter().enumerate() {
        if node.kind != NodeKind::Decision {
            continue;
        }
        checked_decisions = checked_decisions.saturating_add(1);
        let Some(cutoff) = node.decision_cutoff_utc else {
            return Err(RefereeError::InvalidGraph(format!(
                "decision node '{}' missing decision_cutoff_utc",
                node.id
            )));
        };
        match &states[i] {
            Some(NodeAvail::Known { avail, .. }) => {
                if *avail > cutoff {
                    let excess_ms = (*avail - cutoff).num_milliseconds();
                    let witness_path = build_witness_known(i, &plan.nodes, &states);
                    return Ok(RefereeVerdict::Leak {
                        offending_decision: node.id.clone(),
                        cutoff_utc: cutoff,
                        observed_available_utc: *avail,
                        excess_ms,
                        witness_path,
                        reason: format!(
                            "decision '{}' cutoff {} precedes dependency availability {} by +{} ms",
                            node.id,
                            cutoff.to_rfc3339(),
                            avail.to_rfc3339(),
                            excess_ms
                        ),
                    });
                }
                let slack = (cutoff - *avail).num_milliseconds();
                if slack < min_slack_ms {
                    min_slack_ms = slack;
                }
            }
            Some(NodeAvail::Unknown {
                root_node, reason, ..
            }) => {
                if first_unknown.is_none() {
                    first_unknown = Some(RefereeVerdict::Unknown {
                        offending_node: plan.nodes[*root_node].id.clone(),
                        witness_path: build_witness_unknown(i, &plan.nodes, &states),
                        reason: reason.clone(),
                    });
                }
            }
            None => {
                return Err(RefereeError::InvalidGraph(format!(
                    "internal error: node '{}' unvisited",
                    node.id
                )));
            }
        }
    }

    if checked_decisions == 0 {
        return Err(RefereeError::InvalidGraph(
            "plan graph contains zero Decision nodes to certify".to_owned(),
        ));
    }

    if let Some(unk) = first_unknown {
        return Ok(unk);
    }

    let cert = sha256_certificate(plan, checked_decisions, min_slack_ms);
    Ok(RefereeVerdict::Pass {
        checked_decisions,
        min_slack_ms,
        certificate_sha256: cert,
    })
}

/// Optimized Rust conventional comparator (`S_3`): independently re-scans and evaluates
/// the reachable ancestor cone for each Decision cutoff from scratch (per-decision post-order
/// memoization with zero cross-decision reuse).
///
/// Shares identical graph parsing, validation, node evaluation (`evaluate_single_node`),
/// diamond-DAG maximum-availability semantics, and `LEAK > UNKNOWN > PASS` priority with
/// [`verify_plan_graph`], ensuring exact algorithmic equivalence on arbitrary DAGs.
pub fn verify_plan_graph_rescan_comparator(
    plan: &PlanGraph,
) -> Result<RefereeVerdict, RefereeError> {
    let n = plan.nodes.len();
    if n == 0 {
        return Err(RefereeError::InvalidGraph(
            "plan graph contains zero nodes".to_owned(),
        ));
    }

    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (i, node) in plan.nodes.iter().enumerate() {
        if id_to_idx.insert(node.id.as_str(), i).is_some() {
            return Err(RefereeError::InvalidGraph(format!(
                "duplicate node id '{}'",
                node.id
            )));
        }
    }

    let mut parents_idx: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, node) in plan.nodes.iter().enumerate() {
        for p_id in &node.parents {
            let Some(&p_i) = id_to_idx.get(p_id.as_str()) else {
                return Err(RefereeError::MissingParent {
                    child: node.id.clone(),
                    parent: p_id.clone(),
                });
            };
            parents_idx[i].push(p_i);
        }
    }

    let mut checked_decisions = 0usize;
    let mut min_slack_ms = i64::MAX;
    let mut first_unknown: Option<RefereeVerdict> = None;

    // Reusable buffers cleared logically per decision via monotonic epoch counters.
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut eval_epoch = vec![0u32; n];
    let mut visiting_epoch = vec![0u32; n];
    let mut states: Vec<Option<NodeAvail>> = vec![None; n];
    let mut epoch = 0u32;

    for (d_idx, node) in plan.nodes.iter().enumerate() {
        if node.kind != NodeKind::Decision {
            continue;
        }
        let Some(cutoff) = node.decision_cutoff_utc else {
            return Err(RefereeError::InvalidGraph(format!(
                "decision node '{}' missing decision_cutoff_utc",
                node.id
            )));
        };
        checked_decisions = checked_decisions.saturating_add(1);
        epoch = epoch.wrapping_add(1);
        if epoch == 0 {
            eval_epoch.fill(0);
            visiting_epoch.fill(0);
            epoch = 1;
        }
        stack.clear();
        stack.push((d_idx, false));

        while let Some((u, expanded)) = stack.pop() {
            if expanded {
                visiting_epoch[u] = 0;
                if eval_epoch[u] == epoch {
                    continue;
                }
                let st = evaluate_single_node(u, &plan.nodes[u], &parents_idx[u], &states)?;
                states[u] = Some(st);
                eval_epoch[u] = epoch;
            } else {
                if eval_epoch[u] == epoch {
                    continue;
                }
                if visiting_epoch[u] == epoch {
                    return Err(RefereeError::CycleDetected { remaining: 1 });
                }
                visiting_epoch[u] = epoch;
                stack.push((u, true));
                for &p in parents_idx[u].iter().rev() {
                    if eval_epoch[p] != epoch {
                        if visiting_epoch[p] == epoch {
                            return Err(RefereeError::CycleDetected { remaining: 1 });
                        }
                        stack.push((p, false));
                    }
                }
            }
        }

        match &states[d_idx] {
            Some(NodeAvail::Known { avail, .. }) => {
                if *avail > cutoff {
                    let excess_ms = (*avail - cutoff).num_milliseconds();
                    let witness_path = build_witness_known(d_idx, &plan.nodes, &states);
                    return Ok(RefereeVerdict::Leak {
                        offending_decision: node.id.clone(),
                        cutoff_utc: cutoff,
                        observed_available_utc: *avail,
                        excess_ms,
                        witness_path,
                        reason: format!(
                            "decision '{}' cutoff {} precedes dependency availability {} by +{} ms",
                            node.id,
                            cutoff.to_rfc3339(),
                            avail.to_rfc3339(),
                            excess_ms
                        ),
                    });
                }
                let slack = (cutoff - *avail).num_milliseconds();
                if slack < min_slack_ms {
                    min_slack_ms = slack;
                }
            }
            Some(NodeAvail::Unknown {
                root_node, reason, ..
            }) => {
                if first_unknown.is_none() {
                    first_unknown = Some(RefereeVerdict::Unknown {
                        offending_node: plan.nodes[*root_node].id.clone(),
                        witness_path: build_witness_unknown(d_idx, &plan.nodes, &states),
                        reason: reason.clone(),
                    });
                }
            }
            None => {
                return Err(RefereeError::InvalidGraph(format!(
                    "internal error: decision '{}' unvisited in comparator",
                    node.id
                )));
            }
        }
    }

    if checked_decisions == 0 {
        return Err(RefereeError::InvalidGraph(
            "plan graph contains zero Decision nodes to certify".to_owned(),
        ));
    }

    if let Some(unk) = first_unknown {
        return Ok(unk);
    }

    Ok(RefereeVerdict::Pass {
        checked_decisions,
        min_slack_ms,
        certificate_sha256: sha256_certificate(plan, checked_decisions, min_slack_ms),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub total_nodes: usize,
    pub total_edges: usize,
    pub decisions: usize,
    pub runs: usize,
    pub referee_median_ms: f64,
    pub rescan_median_ms: f64,
    pub speedup_x: f64,
    pub verdicts_match: bool,
}

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, 0)
        .single()
        .unwrap_or_else(Utc::now)
}

/// Build a synthetic multi-day rolling-window quant pipeline DAG (`days` decisions × `features`
/// per day with 60-day rolling dependencies) to benchmark incremental propagation vs per-cutoff
/// ancestor re-scanning (`S_3`) honestly in pure Rust.
pub fn benchmark_incremental_vs_rescan(
    days: usize,
    features_per_day: usize,
    runs: usize,
) -> Result<BenchReport, RefereeError> {
    let base = utc(2022, 1, 1, 0, 0);
    let mut nodes = Vec::with_capacity(days * (features_per_day + 2));
    let mut edges = 0usize;

    for d in 0..days {
        let obs_ts = base + Duration::days(d as i64);
        let raw_id = format!("raw_d{d}");
        nodes.push(PlanNode {
            id: raw_id.clone(),
            kind: NodeKind::RawObservation,
            event_time_utc: Some(obs_ts),
            release_time_utc: Some(obs_ts + Duration::hours(1)),
            receipt_time_utc: Some(obs_ts + Duration::hours(1)),
            processing_latency_ms: 5,
            vintage_id: Some(format!("v{d}")),
            content_sha256: None,
            parents: Vec::new(),
            decision_cutoff_utc: None,
            opaque_pretraining_cutoff_utc: None,
        });

        let mut feat_ids = Vec::with_capacity(features_per_day);
        for f in 0..features_per_day {
            let fid = format!("feat_d{d}_f{f}");
            let mut ps = vec![raw_id.clone()];
            if d > 0 {
                // Rolling chain linking back into prior day's feature state (shared ancestor DAG!)
                ps.push(format!("feat_d{}_f{f}", d - 1));
            }
            edges = edges.saturating_add(ps.len());
            nodes.push(PlanNode {
                id: fid.clone(),
                kind: NodeKind::RollingWindow,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 1,
                vintage_id: None,
                content_sha256: None,
                parents: ps,
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            });
            feat_ids.push(fid);
        }

        edges = edges.saturating_add(feat_ids.len());
        nodes.push(PlanNode {
            id: format!("dec_d{d}"),
            kind: NodeKind::Decision,
            event_time_utc: None,
            release_time_utc: None,
            receipt_time_utc: None,
            processing_latency_ms: 0,
            vintage_id: None,
            content_sha256: None,
            parents: feat_ids,
            decision_cutoff_utc: Some(obs_ts + Duration::hours(24)),
            opaque_pretraining_cutoff_utc: None,
        });
    }

    let plan = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: format!("bench_{days}d_{features_per_day}f"),
        nodes,
    };

    let n_runs = runs.max(3);
    let mut t_ref = Vec::with_capacity(n_runs);
    let mut t_cmp = Vec::with_capacity(n_runs);
    let mut last_match = true;

    for _ in 0..n_runs {
        let a0 = Instant::now();
        let v_ref = verify_plan_graph(&plan)?;
        t_ref.push(a0.elapsed().as_secs_f64() * 1000.0);

        let b0 = Instant::now();
        let v_cmp = verify_plan_graph_rescan_comparator(&plan)?;
        t_cmp.push(b0.elapsed().as_secs_f64() * 1000.0);

        if v_ref != v_cmp {
            last_match = false;
        }
    }

    t_ref.sort_by(|a, b| a.total_cmp(b));
    t_cmp.sort_by(|a, b| a.total_cmp(b));
    let med_ref = t_ref[n_runs / 2];
    let med_cmp = t_cmp[n_runs / 2];
    let speedup_x = if med_ref > 1e-6 {
        med_cmp / med_ref
    } else {
        0.0
    };

    Ok(BenchReport {
        total_nodes: plan.nodes.len(),
        total_edges: edges,
        decisions: days,
        runs: n_runs,
        referee_median_ms: med_ref,
        rescan_median_ms: med_cmp,
        speedup_x,
        verdicts_match: last_match,
    })
}

/// Five canonical adversarial PiT fixtures (COT clean, COT Tue/Fri leak, full-sample z-score leak,
/// vintage restatement leak, and opaque pretrained LLM UNKNOWN).
pub fn build_demo_fixtures() -> Vec<(&'static str, PlanGraph)> {
    // 1. Clean COT Monday decision (Tuesday event 2024-03-05 -> released Fri 2024-03-08 20:30Z -> Mon trade 2024-03-11 09:00Z)
    let cot_clean = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "cot_monday_clean".to_owned(),
        nodes: vec![
            PlanNode {
                id: "cftc_cot_20240305".to_owned(),
                kind: NodeKind::RawObservation,
                event_time_utc: Some(utc(2024, 3, 5, 21, 0)),
                release_time_utc: Some(utc(2024, 3, 8, 20, 30)),
                receipt_time_utc: Some(utc(2024, 3, 8, 20, 31)),
                processing_latency_ms: 500,
                vintage_id: Some("cftc-2024-w10".to_owned()),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "feat_cot_net_z".to_owned(),
                kind: NodeKind::FeatureTransform,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 100,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["cftc_cot_20240305".to_owned()],
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "trade_monday_open".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["feat_cot_net_z".to_owned()],
                decision_cutoff_utc: Some(utc(2024, 3, 11, 9, 0)),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };

    // 2. Classic COT Lookahead Leak: Wednesday trade (2024-03-06) reads Tuesday COT (released Friday 2024-03-08 20:30Z!)
    let cot_leak = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "cot_wednesday_leak".to_owned(),
        nodes: vec![
            cot_clean.nodes[0].clone(),
            cot_clean.nodes[1].clone(),
            PlanNode {
                id: "trade_wednesday_open".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["feat_cot_net_z".to_owned()],
                decision_cutoff_utc: Some(utc(2024, 3, 6, 9, 0)),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };

    // 3. Full-Sample Normalization Leak: 2023-06-01 trade uses scaler fit on 2024-12-31 close!
    let norm_leak = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "full_sample_zscore_leak".to_owned(),
        nodes: vec![
            PlanNode {
                id: "price_2023_05_31".to_owned(),
                kind: NodeKind::RawObservation,
                event_time_utc: Some(utc(2023, 5, 31, 20, 0)),
                release_time_utc: Some(utc(2023, 5, 31, 20, 1)),
                receipt_time_utc: Some(utc(2023, 5, 31, 20, 1)),
                processing_latency_ms: 10,
                vintage_id: Some("ohlcv-20230531".to_owned()),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "price_2024_12_31_future".to_owned(),
                kind: NodeKind::RawObservation,
                event_time_utc: Some(utc(2024, 12, 31, 20, 0)),
                release_time_utc: Some(utc(2024, 12, 31, 20, 1)),
                receipt_time_utc: Some(utc(2024, 12, 31, 20, 1)),
                processing_latency_ms: 10,
                vintage_id: Some("ohlcv-20241231".to_owned()),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "global_zscore_scaler".to_owned(),
                kind: NodeKind::Normalization,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 5,
                vintage_id: None,
                content_sha256: None,
                parents: vec![
                    "price_2023_05_31".to_owned(),
                    "price_2024_12_31_future".to_owned(),
                ],
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "decision_2023_06_01".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["global_zscore_scaler".to_owned()],
                decision_cutoff_utc: Some(utc(2023, 6, 1, 9, 0)),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };

    // 4. Fundamental Vintage Restatement Leak: Q1 EPS restated in Aug 2024 consumed in May 2024 trade!
    let vintage_leak = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "fundamental_restatement_leak".to_owned(),
        nodes: vec![
            PlanNode {
                id: "eps_2024q1_restated".to_owned(),
                kind: NodeKind::VintageRevision,
                event_time_utc: Some(utc(2024, 3, 31, 23, 59)),
                release_time_utc: Some(utc(2024, 8, 14, 12, 0)),
                receipt_time_utc: Some(utc(2024, 8, 14, 12, 5)),
                processing_latency_ms: 50,
                vintage_id: Some("2024Q1-restatement-v2".to_owned()),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "decision_2024_05_15".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["eps_2024q1_restated".to_owned()],
                decision_cutoff_utc: Some(utc(2024, 5, 15, 9, 0)),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };

    // 5. Opaque Pretrained LLM Agent -> UNKNOWN (never PASS!)
    let opaque_llm = PlanGraph {
        schema_version: "thermo-referee.plan.v1".to_owned(),
        plan_id: "opaque_llm_agent_unknown".to_owned(),
        nodes: vec![
            PlanNode {
                id: "foundation_llm_weights".to_owned(),
                kind: NodeKind::PretrainedModel,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 200,
                vintage_id: Some("opaque-weights".to_owned()),
                content_sha256: None,
                parents: Vec::new(),
                decision_cutoff_utc: None,
                opaque_pretraining_cutoff_utc: None,
            },
            PlanNode {
                id: "llm_trade_2023_10_01".to_owned(),
                kind: NodeKind::Decision,
                event_time_utc: None,
                release_time_utc: None,
                receipt_time_utc: None,
                processing_latency_ms: 0,
                vintage_id: None,
                content_sha256: None,
                parents: vec!["foundation_llm_weights".to_owned()],
                decision_cutoff_utc: Some(utc(2023, 10, 1, 9, 0)),
                opaque_pretraining_cutoff_utc: None,
            },
        ],
    };

    vec![
        ("1. COT Monday Trade (Clean PiT)", cot_clean),
        (
            "2. COT Wednesday Trade (Tue-event / Fri-release Leak)",
            cot_leak,
        ),
        ("3. Full-Sample Z-Score Normalization Leak", norm_leak),
        ("4. Fundamental Q1 Restatement Vintage Leak", vintage_leak),
        (
            "5. Opaque LLM Pretraining Cutoff (Must Return UNKNOWN)",
            opaque_llm,
        ),
    ]
}
