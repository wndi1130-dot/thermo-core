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

/// Jensen, Kelly & Pedersen (2023, JF) Empirical-Bayes shrinkage of annualized Sharpe ratio.
pub fn jkp_empirical_bayes_sharpe(sr_hat: f64, t_years: f64, prior_tau: f64) -> f64 {
    if t_years <= 0.0 || prior_tau <= 0.0 || !sr_hat.is_finite() {
        return 0.0;
    }
    let tau2 = prior_tau * prior_tau;
    let se2 = (1.0 + 0.5 * sr_hat * sr_hat) / t_years;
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
        jkp_eb_sharpe_tau025: jkp_empirical_bayes_sharpe(raw_sharpe, t_years, 0.25),
        jkp_eb_sharpe_tau040: jkp_empirical_bayes_sharpe(raw_sharpe, t_years, 0.40),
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
