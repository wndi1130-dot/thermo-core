use serde::{Deserialize, Serialize};

use crate::provenance::RefereeVerdict;

const LAMBDA_GRID: [f64; 4] = [1.0 / 16.0, 0.25, 0.5, 1.0];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EProcessSpec {
    pub downside_bound_b: f64,
    pub family_size_m: usize,
    pub alpha: f64,
    pub days_per_year: f64,
}

impl Default for EProcessSpec {
    fn default() -> Self {
        Self {
            downside_bound_b: 0.02,
            family_size_m: 1,
            alpha: 0.05,
            days_per_year: 365.25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EProcessEvaluation {
    pub n_obs: usize,
    pub downside_bound_b: f64,
    pub bound_violations: usize,
    pub family_threshold: f64,
    pub raw_sharpe: f64,
    pub jkp_eb_sharpe_tau025: f64,
    pub jkp_eb_sharpe_tau040: f64,
    pub final_e_value: f64,
    pub max_e_value: f64,
    pub log10_max_e: f64,
    pub evidence_pass: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlvrGateVerdict {
    pub pit_valid: bool,
    pub evidence_pass: bool,
    pub risk_ok: bool,
    pub rlvr_reward: u8, // 1 iff pit_valid && evidence_pass && risk_ok; else 0
    pub reason: String,
}

/// Jensen, Kelly & Pedersen (2023, *JF*) Empirical-Bayes shrinkage of annualized Sharpe ratio,
/// using Lo (2002) per-period Sharpe variance scaling:
/// `se^2(SR_ann) = (1 + 0.5 * SR_ann^2 / days_per_year) / T_years`.
pub fn jkp_empirical_bayes_sharpe(
    sr_hat: f64,
    t_years: f64,
    prior_tau: f64,
    days_per_year: f64,
) -> f64 {
    if t_years <= 0.0 || prior_tau <= 0.0 || days_per_year <= 0.0 || !sr_hat.is_finite() {
        return 0.0;
    }
    let tau2 = prior_tau * prior_tau;
    let sr_per_period_sq = (sr_hat * sr_hat) / days_per_year;
    let se2 = (1.0 + 0.5 * sr_per_period_sq) / t_years;
    sr_hat * (tau2 / (tau2 + se2))
}

fn mean_std(xs: &[f64]) -> (f64, f64) {
    let n = xs.len();
    if n < 2 {
        return (0.0, 0.0);
    }
    let mean = xs.iter().sum::<f64>() / (n as f64);
    let var = xs.iter().map(|&v| (v - mean).powi(2)).sum::<f64>() / ((n - 1) as f64);
    (mean, var.sqrt())
}

/// Ramdas–Grünwald–Vovk–Shafer (2023, *Statistical Science*) 4-point grid mixture one-sided
/// bounded supermartingale E-Process:
/// `X_t = min(1.0, D_t / b)`, `E_t = (1/4) * sum_{lam in {1/16,1/4,1/2,1}} prod_{s=1..t} (1 + lam * X_s)`.
///
/// **Preconditions for anytime-valid Type-I error control (`P_0(sup_t E_t >= M/alpha) <= alpha`):**
/// 1. Conditional null: `E[D_t | F_{t-1}] <= 0` for all `t >= 1`.
/// 2. Ex-ante lower bound: `D_t >= -b` almost surely (`b` must be fixed before observing `D_t`,
///    never tuned post hoc on the sample). Because `X_t = min(1, D_t / b) <= D_t / b`,
///    `E[X_t | F_{t-1}] <= 0` and `1 + lam * X_t >= 0` hold under the null.
/// 3. Fail-closed violation handling: any non-finite observation or observation with `D_t < -b`
///    increments `bound_violations` and forces `evidence_pass = false`.
/// 4. Multiplicity control: Ville's inequality + union bound over `M` equally weighted claims
///    (`family_threshold = M / alpha`).
pub fn evaluate_ramdas_eprocess(d_series: &[f64], spec: &EProcessSpec) -> EProcessEvaluation {
    let n = d_series.len();
    let b = spec.downside_bound_b.max(1e-6);
    let m = spec.family_size_m.max(1) as f64;
    let alpha = spec.alpha.clamp(1e-6, 0.5);
    let family_threshold = m / alpha;
    let days_per_yr = spec.days_per_year.max(1.0);

    let (mu, sd) = mean_std(d_series);
    let raw_sharpe = if sd > 1e-12 {
        (mu / sd) * days_per_yr.sqrt()
    } else {
        0.0
    };
    let t_years = (n as f64) / days_per_yr;

    let mut log_w = [0.0_f64; 4];
    let mut max_log_e = 0.0_f64;
    let mut final_log_e = 0.0_f64;
    let mut bound_violations = 0usize;

    let log_mean_exp = |arr: &[f64; 4]| -> f64 {
        let mut m_lw = f64::NEG_INFINITY;
        for &v in arr {
            if v.is_finite() && v > m_lw {
                m_lw = v;
            }
        }
        if !m_lw.is_finite() {
            return f64::NEG_INFINITY;
        }
        let sum_exp: f64 = arr
            .iter()
            .map(|&v| if v.is_finite() { (v - m_lw).exp() } else { 0.0 })
            .sum();
        if sum_exp <= 0.0 {
            f64::NEG_INFINITY
        } else {
            m_lw + (0.25 * sum_exp).ln()
        }
    };

    for &d_t in d_series {
        if !d_t.is_finite() || d_t < -b {
            bound_violations = bound_violations.saturating_add(1);
            continue;
        }
        let x_t = (d_t / b).min(1.0);
        for (k, &lam) in LAMBDA_GRID.iter().enumerate() {
            let fac = 1.0 + lam * x_t;
            if fac <= 0.0 {
                log_w[k] = f64::NEG_INFINITY;
            } else {
                log_w[k] += fac.ln();
            }
        }
        let cur_log_e = log_mean_exp(&log_w);
        if cur_log_e > max_log_e {
            max_log_e = cur_log_e;
        }
        final_log_e = cur_log_e;
    }

    let log10_max_e = max_log_e / std::f64::consts::LN_10;
    let max_e = if max_log_e > 700.0 {
        f64::MAX
    } else {
        max_log_e.exp()
    };
    let final_e = if !final_log_e.is_finite() {
        0.0
    } else if final_log_e > 700.0 {
        f64::MAX
    } else {
        final_log_e.exp()
    };

    let evidence_pass = bound_violations == 0 && n > 0 && max_log_e >= family_threshold.ln();
    EProcessEvaluation {
        n_obs: n,
        downside_bound_b: b,
        bound_violations,
        family_threshold,
        raw_sharpe,
        jkp_eb_sharpe_tau025: jkp_empirical_bayes_sharpe(raw_sharpe, t_years, 0.25, days_per_yr),
        jkp_eb_sharpe_tau040: jkp_empirical_bayes_sharpe(raw_sharpe, t_years, 0.40, days_per_yr),
        final_e_value: final_e,
        max_e_value: max_e,
        log10_max_e,
        evidence_pass,
    }
}

/// Combined RLVR promotion gate `G_{j,t+1} = 1{PiT_valid && E_t >= M/alpha && RiskOK}`.
pub fn evaluate_rlvr_gate(
    pit: &RefereeVerdict,
    ep: &EProcessEvaluation,
    risk_ok: bool,
) -> RlvrGateVerdict {
    let pit_valid = matches!(pit, RefereeVerdict::Pass { .. });
    let evidence_pass = ep.evidence_pass;
    let reward = u8::from(pit_valid && evidence_pass && risk_ok);
    let reason = if reward == 1 {
        format!(
            "PASS: PiT certified, max_e={:.2} >= {:.2}, risk_ok=true",
            ep.max_e_value, ep.family_threshold
        )
    } else if !pit_valid {
        "REJECT(0): PiT temporal provenance failed (LEAK or UNKNOWN)".to_owned()
    } else if ep.bound_violations > 0 {
        format!(
            "REJECT(0): {} observations violated downside bound b={:.4}",
            ep.bound_violations, ep.downside_bound_b
        )
    } else if !evidence_pass {
        format!(
            "REJECT(0): max_e={:.2} < threshold {:.2}",
            ep.max_e_value, ep.family_threshold
        )
    } else {
        "REJECT(0): risk_ok=false".to_owned()
    };
    RlvrGateVerdict {
        pit_valid,
        evidence_pass,
        risk_ok,
        rlvr_reward: reward,
        reason,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnsBettingEvaluation {
    pub n_obs: usize,
    pub downside_bound_b: f64,
    pub bound_violations: usize,
    pub family_threshold: f64,
    pub raw_sharpe: f64,
    pub jkp_eb_sharpe_tau025: f64,
    pub final_lambda: f64,
    pub final_e_value: f64,
    pub max_e_value: f64,
    pub log10_max_e: f64,
    pub stopping_time: Option<usize>,
    pub evidence_pass: bool,
}

/// Waudby-Smith & Ramdas (2024, *JRSS-B*) / Cutkosky & Orabona (2018) Adaptive Online Newton Step
/// (ONS) predictable betting supermartingale E-Process.
///
/// **Exact Supermartingale Guarantee**:
/// - Rescaled observation `X_t = min(1.0, D_t / b) in [-1, 1]` satisfies `E[X_t | F_{t-1}] <= 0`
///   under the conditional null `E[D_t | F_{t-1}] <= 0` and ex-ante lower bound `D_t >= -b` a.s.
///   *(Important caveat: observing zero sample violations `D_t >= -b` does not prove the true
///   generating distribution is bounded below by `-b`; rare left-tail crashes worse than `-b`
///   violate the supermartingale assumption.)*
/// - Betting fraction `lambda_t in [0, 0.5]` is strictly `F_{t-1}`-measurable (updated *after*
///   scoring `X_t`), so `1 + lambda_t * X_t >= 0.5 > 0` and `E[E_t | F_{t-1}] <= E_{t-1}`.
/// - Note: to avoid cherry-picking between `grid` and `ons`, use [`evaluate_combined_eprocess`],
///   whose equal-weight average `0.5 * E_grid + 0.5 * E_ons` is itself a valid supermartingale.
pub fn evaluate_ons_betting_eprocess(
    d_series: &[f64],
    spec: &EProcessSpec,
) -> OnsBettingEvaluation {
    let n = d_series.len();
    let b = spec.downside_bound_b.max(1e-6);
    let m = spec.family_size_m.max(1) as f64;
    let alpha = spec.alpha.clamp(1e-6, 0.5);
    let family_threshold = m / alpha;
    let log_thresh = family_threshold.ln();
    let days_per_yr = spec.days_per_year.max(1.0);

    let (mu, sd) = mean_std(d_series);
    let raw_sharpe = if sd > 1e-12 {
        (mu / sd) * days_per_yr.sqrt()
    } else {
        0.0
    };
    let t_years = (n as f64) / days_per_yr;

    // Exact exp-concavity constant for f_t(lam) = -ln(1 + lam * X_t) on |lam * X_t| <= 0.5
    let eta = 2.0_f64 / (2.0_f64 - 3.0_f64.ln());
    let mut lam = 0.0_f64;
    let mut a_acc = 1.0_f64;
    let mut log_e = 0.0_f64;
    let mut max_log_e = 0.0_f64;
    let mut stopping_time: Option<usize> = None;
    let mut bound_violations = 0usize;

    for (idx, &d_t) in d_series.iter().enumerate() {
        if !d_t.is_finite() || d_t < -b {
            bound_violations = bound_violations.saturating_add(1);
            continue;
        }
        let x_t = (d_t / b).min(1.0);
        // 1. Score wealth strictly with predictable F_{t-1} bet `lam`
        let denom = 1.0 + lam * x_t;
        log_e += denom.ln();
        if log_e > max_log_e {
            max_log_e = log_e;
        }
        if stopping_time.is_none() && log_e >= log_thresh {
            stopping_time = Some(idx + 1);
        }
        // 2. Update ONS bet for step t+1 using gradient z_t = -X_t / (1 + lam * X_t)
        let z_t = -x_t / denom;
        a_acc += z_t * z_t;
        lam = (lam - eta * z_t / a_acc).clamp(0.0, 0.5);
    }

    let log10_max_e = max_log_e / std::f64::consts::LN_10;
    let max_e = if max_log_e > 700.0 {
        f64::MAX
    } else {
        max_log_e.exp()
    };
    let final_e = if log_e > 700.0 { f64::MAX } else { log_e.exp() };
    let evidence_pass = bound_violations == 0 && n > 0 && max_log_e >= log_thresh;

    OnsBettingEvaluation {
        n_obs: n,
        downside_bound_b: b,
        bound_violations,
        family_threshold,
        raw_sharpe,
        jkp_eb_sharpe_tau025: jkp_empirical_bayes_sharpe(raw_sharpe, t_years, 0.25, days_per_yr),
        final_lambda: lam,
        final_e_value: final_e,
        max_e_value: max_e,
        log10_max_e,
        stopping_time: if bound_violations == 0 {
            stopping_time
        } else {
            None
        },
        evidence_pass,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbhDiscovery {
    pub id: String,
    pub e_value: f64,
    pub rank: usize,
    pub threshold: f64,
    pub discovered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbhReport {
    pub alpha: f64,
    pub family_size_m: usize,
    pub discoveries: usize,
    pub items: Vec<EbhDiscovery>,
}

/// Valid equal-weight mixture of the 4-point Grid supermartingale and the adaptive ONS betting
/// supermartingale (`E_comb(t) = 0.5 * E_grid(t) + 0.5 * E_ons(t)`), eliminating method-selection
/// p-hacking while preserving exact Ville Type-I error control.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CombinedEProcessEvaluation {
    pub grid: EProcessEvaluation,
    pub ons: OnsBettingEvaluation,
    pub combined_final_e_value: f64,
    pub combined_max_e_value: f64,
    pub family_threshold: f64,
    pub bound_violations: usize,
    pub evidence_pass: bool,
}

/// Evaluate `E_comb(t) = 0.5 * E_grid(t) + 0.5 * E_ons(t)` step-by-step so the running supremum is
/// computed on the actual mixture supermartingale (not `0.5 * max E_grid + 0.5 * max E_ons`).
pub fn evaluate_combined_eprocess(
    d_series: &[f64],
    spec: &EProcessSpec,
) -> CombinedEProcessEvaluation {
    let grid = evaluate_ramdas_eprocess(d_series, spec);
    let ons = evaluate_ons_betting_eprocess(d_series, spec);
    let b = spec.downside_bound_b.max(1e-6);
    let m = spec.family_size_m.max(1) as f64;
    let alpha = spec.alpha.clamp(1e-6, 0.5);
    let family_threshold = m / alpha;

    // Track exact step-by-step mixture E_comb(t) = 0.5 * E_grid(t) + 0.5 * E_ons(t) in log space
    let eta = 2.0_f64 / (2.0_f64 - 3.0_f64.ln());
    let mut log_w = [0.0_f64; 4];
    let mut lam = 0.0_f64;
    let mut a_acc = 1.0_f64;
    let mut log_ons = 0.0_f64;
    let mut max_log_comb = 0.0_f64;
    let mut final_log_comb = 0.0_f64;
    let mut bound_violations = 0usize;

    let log_add_half = |a: f64, b_val: f64| -> f64 {
        let m_ab = a.max(b_val);
        if !m_ab.is_finite() {
            return f64::NEG_INFINITY;
        }
        m_ab + (0.5 * ((a - m_ab).exp() + (b_val - m_ab).exp())).ln()
    };

    for &d_t in d_series {
        if !d_t.is_finite() || d_t < -b {
            bound_violations = bound_violations.saturating_add(1);
            continue;
        }
        let x_t = (d_t / b).min(1.0);
        for (k, &glam) in LAMBDA_GRID.iter().enumerate() {
            let fac = 1.0 + glam * x_t;
            if fac <= 0.0 {
                log_w[k] = f64::NEG_INFINITY;
            } else {
                log_w[k] += fac.ln();
            }
        }
        let m_lw = log_w
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(f64::NEG_INFINITY, f64::max);
        let log_grid = if m_lw.is_finite() {
            let s: f64 = log_w
                .iter()
                .map(|&v| if v.is_finite() { (v - m_lw).exp() } else { 0.0 })
                .sum();
            if s > 0.0 {
                m_lw + (0.25 * s).ln()
            } else {
                f64::NEG_INFINITY
            }
        } else {
            f64::NEG_INFINITY
        };

        let denom = 1.0 + lam * x_t;
        log_ons += denom.ln();
        let z_t = -x_t / denom;
        a_acc += z_t * z_t;
        lam = (lam - eta * z_t / a_acc).clamp(0.0, 0.5);

        let cur_log_comb = log_add_half(log_grid, log_ons);
        if cur_log_comb > max_log_comb {
            max_log_comb = cur_log_comb;
        }
        final_log_comb = cur_log_comb;
    }

    let combined_max_e_value = if max_log_comb > 700.0 {
        f64::MAX
    } else {
        max_log_comb.exp()
    };
    let combined_final_e_value = if !final_log_comb.is_finite() {
        0.0
    } else if final_log_comb > 700.0 {
        f64::MAX
    } else {
        final_log_comb.exp()
    };
    let evidence_pass =
        bound_violations == 0 && !d_series.is_empty() && max_log_comb >= family_threshold.ln();

    CombinedEProcessEvaluation {
        grid,
        ons,
        combined_final_e_value,
        combined_max_e_value,
        family_threshold,
        bound_violations,
        evidence_pass,
    }
}

/// Wang & Ramdas (2022, *JRSS-B*) `e-BH` False Discovery Rate (FDR) control procedure.
///
/// Guarantees `FDR <= alpha` under **arbitrary dependence** across `M` candidate strategies:
/// sort `e_(1) >= e_(2) >= ... >= e_(M)` and find largest `k*` with `e_(k*) >= M / (k* * alpha)`.
///
/// **Important mathematical requirements**:
/// 1. Pass valid e-values (`E_0[e_i] <= 1`), such as `final_e_value` at a fixed horizon or
///    individual stopping time — **NOT** the unadjusted running maximum `max_e_value` (if only
///    `max_e_value` is available, calibrate via `sqrt(max_e) - 1` or Ramdas's e-calibrator).
/// 2. `total_family_size_m` must cover **every** strategy tried (including failed/bound-violating
///    candidates, which contribute `e = 0`). Passing `total_family_size_m > candidates.len()`
///    pads the family with zero e-values without shrinking `M`.
pub fn evaluate_ebh_fdr(
    candidates: &[(String, f64)],
    alpha: f64,
    total_family_size_m: usize,
) -> EbhReport {
    let m = total_family_size_m.max(candidates.len());
    let a = alpha.clamp(1e-6, 0.5);
    if m == 0 {
        return EbhReport {
            alpha: a,
            family_size_m: 0,
            discoveries: 0,
            items: Vec::new(),
        };
    }

    let mut indexed: Vec<(usize, &str, f64)> = candidates
        .iter()
        .enumerate()
        .map(|(i, (id, e))| {
            (
                i,
                id.as_str(),
                if e.is_finite() && *e >= 0.0 { *e } else { 0.0 },
            )
        })
        .collect();
    indexed.sort_by(|x, y| y.2.total_cmp(&x.2));

    let mut k_star = 0usize;
    for (pos, &(_, _, e_val)) in indexed.iter().enumerate() {
        let rank = pos + 1;
        let thresh = (m as f64) / ((rank as f64) * a);
        if e_val >= thresh {
            k_star = rank;
        }
    }

    let items = indexed
        .iter()
        .enumerate()
        .map(|(pos, &(_, id, e_val))| {
            let rank = pos + 1;
            let thresh = (m as f64) / ((rank as f64) * a);
            EbhDiscovery {
                id: id.to_owned(),
                e_value: e_val,
                rank,
                threshold: thresh,
                discovered: rank <= k_star,
            }
        })
        .collect();

    EbhReport {
        alpha: a,
        family_size_m: m,
        discoveries: k_star,
        items,
    }
}
