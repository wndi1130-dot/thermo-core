use crate::canonical::{
    CustodianLockGuard, DateScanPolicy, HARD_MAX_DATE_YYYYMMDD, ProcessIdentity, ProcessInspector,
    ScannedFileDateBounds, atomic_write_json, canonical_sha256, check_no_bracketed_g6_token,
    format_utc_rfc3339, guard_non_sealed_path, require_finite, sha256_hex, validate_sha256_hex,
    validate_utc_datetime_ceiling, validate_utc_rfc3339_ceiling,
};
use crate::error::CustodianError;
use crate::history::{
    AppendCandidateBatchRequest, AttemptHistoryEventKind, AttemptHistoryLedger, CandidateRole,
    CandidateSpec, DEFAULT_ATTEMPT_HISTORY_PATH, DataDomainKey, EconomicVerdict,
    NewAttemptHistoryEvent, TrialCandidateIntentEntry, TrialsLedger,
    check_builtin_permanent_retirements,
};
use crate::incident::{
    IncidentArchiveInput, IncidentKind, IncidentManifest, write_incident_manifest,
};
use crate::probes::{
    DEFAULT_MIN_FREE_VIRT_BYTES, HostResourceProbe, MeasuredRuntimeProof, RuntimeIntegritySnapshot,
    ScopedPathAuditor, validate_probe_kind,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CUSTODIAN_SCHEMA_VERSION: &str = "thermo-world.v7.custodian-state.v1";
const SETTLED_RECEIPT_SCHEMA_VERSION: &str = "thermo-world.v7.settled-receipt.v1";

/// Pure economic kill-switch thresholds (`Repair #1` + `P1-1` + `P1-2`), strictly separated from
/// cryptographic/system integrity and cryptographically sealed into `custodian_state.json` and
/// `attempt_history.jsonl` at `seal_or_reseal` time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicThresholds {
    pub max_annualized_turnover: f64,
    pub max_annualized_friction_bps: f64,
    pub max_single_day_gap_loss_frac: f64,
    pub max_seasonality_r2: f64,
    pub min_net_sharpe: f64,
    pub min_net_t_stat: f64,
    /// Optional alpha-spanning t-stat floor (`None` disables alpha-spanning gate for pure
    /// risk-premia beta mandates so negative empirical spanning `t` does not cause false kill).
    pub min_spanning_t_stat: Option<f64>,
    pub max_crash_loss_frac: f64,
    pub max_monthly_period_loss_frac: f64,
    pub max_intramonth_shadow_loss_frac: f64,
    pub max_single_root_pnl_share: f64,
}

impl EconomicThresholds {
    /// Immutable Rank 1 Stage K2/K3 thresholds locked 1:1 with `K0_MONTHLY_CADENCE_LOCK_SPEC.json`
    /// (monthly 12x/yr rebalance cadence with 14.0 turnover ceiling and all 11 locked gates).
    pub const fn locked_v7_k2() -> Self {
        Self {
            max_annualized_turnover: 14.0,
            max_annualized_friction_bps: 160.0,
            max_single_day_gap_loss_frac: 0.04,
            max_seasonality_r2: 0.10,
            min_net_sharpe: 0.75,
            min_net_t_stat: 2.5,
            min_spanning_t_stat: Some(2.0),
            max_crash_loss_frac: 0.10,
            max_monthly_period_loss_frac: 0.075,
            max_intramonth_shadow_loss_frac: 0.12,
            max_single_root_pnl_share: 0.30,
        }
    }

    /// Default Stage K2/K3 thresholds aligned 1:1 with `K0_MONTHLY_CADENCE_LOCK_SPEC.json`.
    pub const fn default_v7_k2() -> Self {
        Self::locked_v7_k2()
    }

    /// Plain Multi-Asset Trend & Carry Risk-Premia Beta thresholds aligned 1:1 with the
    /// user-signed `docs/BETA_TREND_CARRY_CHARTER.md` (`CP12`: `<= 50 bps/yr` NAV cap,
    /// `SR >= 0.30` beta floor, `0.0` spanning bar since beta != alpha, `30%` crash tolerance).
    /// Note: `HARD_MAX_DATE_YYYYMMDD = 2025_12_31` remains hard-locked; any `2027+` live/paper
    /// trial requires a separately approved ceiling change.
    pub const fn beta_trend_carry_charter() -> Self {
        Self {
            max_annualized_turnover: 14.0,
            max_annualized_friction_bps: 50.0,
            max_single_day_gap_loss_frac: 0.06,
            max_seasonality_r2: 0.25,
            min_net_sharpe: 0.30,
            min_net_t_stat: 1.0,
            min_spanning_t_stat: None,
            max_crash_loss_frac: 0.30,
            max_monthly_period_loss_frac: 0.12,
            max_intramonth_shadow_loss_frac: 0.18,
            max_single_root_pnl_share: 0.35,
        }
    }

    /// Enforce strict finiteness (`NonFiniteValue`) and domain sanity bounds (`ContractValidation`):
    /// - `max_annualized_turnover > 0.0`, `max_annualized_friction_bps > 0.0`
    /// - `min_net_sharpe > 0.0`, `min_net_t_stat > 0.0`, `min_spanning_t_stat >= 0.0`
    /// - All 6 fractional bounds strictly in `(0.0, 1.0)`.
    pub fn validate(&self) -> Result<(), CustodianError> {
        let turnover = require_finite(self.max_annualized_turnover, "max_annualized_turnover")?;
        if turnover <= 0.0 {
            return Err(CustodianError::ContractValidation {
                field: "max_annualized_turnover".to_owned(),
                detail: format!("threshold must be strictly > 0.0, got {turnover}"),
            });
        }
        let friction = require_finite(
            self.max_annualized_friction_bps,
            "max_annualized_friction_bps",
        )?;
        if friction <= 0.0 {
            return Err(CustodianError::ContractValidation {
                field: "max_annualized_friction_bps".to_owned(),
                detail: format!("threshold must be strictly > 0.0, got {friction}"),
            });
        }
        let sharpe = require_finite(self.min_net_sharpe, "min_net_sharpe")?;
        if sharpe <= 0.0 {
            return Err(CustodianError::ContractValidation {
                field: "min_net_sharpe".to_owned(),
                detail: format!("threshold must be strictly > 0.0, got {sharpe}"),
            });
        }
        let net_t = require_finite(self.min_net_t_stat, "min_net_t_stat")?;
        if net_t <= 0.0 {
            return Err(CustodianError::ContractValidation {
                field: "min_net_t_stat".to_owned(),
                detail: format!("threshold must be strictly > 0.0, got {net_t}"),
            });
        }
        if let Some(raw_span_t) = self.min_spanning_t_stat {
            let span_t = require_finite(raw_span_t, "min_spanning_t_stat")?;
            if span_t < 0.0 {
                return Err(CustodianError::ContractValidation {
                    field: "min_spanning_t_stat".to_owned(),
                    detail: format!("threshold must be >= 0.0 when enabled, got {span_t}"),
                });
            }
        }

        let unit_open_interval_fields = [
            (
                "max_single_day_gap_loss_frac",
                self.max_single_day_gap_loss_frac,
            ),
            ("max_seasonality_r2", self.max_seasonality_r2),
            ("max_crash_loss_frac", self.max_crash_loss_frac),
            (
                "max_monthly_period_loss_frac",
                self.max_monthly_period_loss_frac,
            ),
            (
                "max_intramonth_shadow_loss_frac",
                self.max_intramonth_shadow_loss_frac,
            ),
            ("max_single_root_pnl_share", self.max_single_root_pnl_share),
        ];
        for (name, val) in unit_open_interval_fields {
            let finite = require_finite(val, name)?;
            if finite <= 0.0 || finite >= 1.0 {
                return Err(CustodianError::ContractValidation {
                    field: name.to_owned(),
                    detail: format!(
                        "fractional threshold must lie strictly in (0.0, 1.0), got {finite}"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Verify that EVERY gate in `self` is at least as strict as `baseline` (all `max_*` caps
    /// `<= baseline` and all `min_*` floors `>= baseline`).
    pub fn validate_at_least_as_strict_as(&self, baseline: &Self) -> Result<(), CustodianError> {
        self.validate()?;
        baseline.validate()?;
        let max_caps = [
            (
                "max_annualized_turnover",
                self.max_annualized_turnover,
                baseline.max_annualized_turnover,
            ),
            (
                "max_annualized_friction_bps",
                self.max_annualized_friction_bps,
                baseline.max_annualized_friction_bps,
            ),
            (
                "max_single_day_gap_loss_frac",
                self.max_single_day_gap_loss_frac,
                baseline.max_single_day_gap_loss_frac,
            ),
            (
                "max_seasonality_r2",
                self.max_seasonality_r2,
                baseline.max_seasonality_r2,
            ),
            (
                "max_crash_loss_frac",
                self.max_crash_loss_frac,
                baseline.max_crash_loss_frac,
            ),
            (
                "max_monthly_period_loss_frac",
                self.max_monthly_period_loss_frac,
                baseline.max_monthly_period_loss_frac,
            ),
            (
                "max_intramonth_shadow_loss_frac",
                self.max_intramonth_shadow_loss_frac,
                baseline.max_intramonth_shadow_loss_frac,
            ),
            (
                "max_single_root_pnl_share",
                self.max_single_root_pnl_share,
                baseline.max_single_root_pnl_share,
            ),
        ];
        for (field, actual, limit) in max_caps {
            if actual > limit {
                return Err(CustodianError::ContractValidation {
                    field: field.to_owned(),
                    detail: format!(
                        "cap {actual} is looser than required baseline ceiling {limit}"
                    ),
                });
            }
        }
        let min_floors = [
            (
                "min_net_sharpe",
                self.min_net_sharpe,
                baseline.min_net_sharpe,
            ),
            (
                "min_net_t_stat",
                self.min_net_t_stat,
                baseline.min_net_t_stat,
            ),
        ];
        for (field, actual, floor) in min_floors {
            if actual < floor {
                return Err(CustodianError::ContractValidation {
                    field: field.to_owned(),
                    detail: format!(
                        "floor {actual} is looser than required baseline minimum {floor}"
                    ),
                });
            }
        }
        match (self.min_spanning_t_stat, baseline.min_spanning_t_stat) {
            (Some(actual), Some(floor)) if actual < floor => {
                return Err(CustodianError::ContractValidation {
                    field: "min_spanning_t_stat".to_owned(),
                    detail: format!(
                        "floor {actual} is looser than required baseline minimum {floor}"
                    ),
                });
            }
            (None, Some(floor)) => {
                return Err(CustodianError::ContractValidation {
                    field: "min_spanning_t_stat".to_owned(),
                    detail: format!(
                        "cannot disable spanning gate when baseline requires floor >= {floor}"
                    ),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Deterministically validate and compute canonical SHA-256 of these thresholds (`P1-1`).
    pub fn compute_sha256(&self) -> Result<String, CustodianError> {
        self.validate()?;
        canonical_sha256(self)
    }
}

/// Pure economic kill-switch observations (`Repair #1` + `P1-2`: all 11 locked gates as explicit
/// typed fields). Any breach settles cleanly to `Settled { verdict: Fail, retired: true,
/// next_stage_authorized: false }` — NEVER `AbortedForensicHold`. Non-finite metrics fail closed
/// with `NonFiniteValue` -> `AbortedForensicHold`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicKillSwitches {
    pub annualized_turnover: f64,
    pub annualized_friction_bps: f64,
    pub max_single_day_gap_loss_frac: f64,
    pub seasonality_r2: f64,
    pub net_sharpe: f64,
    pub net_t_stat: f64,
    pub spanning_t_stat: f64,
    pub crash_loss_frac: f64,
    pub worst_monthly_period_loss_frac: f64,
    pub intramonth_shadow_loss_frac: f64,
    pub max_single_root_pnl_share: f64,
    #[serde(default)]
    pub additional_economic_failures: Vec<String>,
}

/// Deterministic outcome of evaluating `EconomicKillSwitches` against `EconomicThresholds`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicEvaluationOutcome {
    pub verdict: EconomicVerdict,
    pub retired: bool,
    pub next_stage_authorized: bool,
    pub failed_economic_gates: Vec<String>,
}

impl EconomicKillSwitches {
    pub fn evaluate(
        &self,
        thresholds: &EconomicThresholds,
    ) -> Result<EconomicEvaluationOutcome, CustodianError> {
        thresholds.validate()?;
        let turnover = require_finite(self.annualized_turnover, "annualized_turnover")?;
        let friction = require_finite(self.annualized_friction_bps, "annualized_friction_bps")?;
        let gap = require_finite(
            self.max_single_day_gap_loss_frac,
            "max_single_day_gap_loss_frac",
        )?;
        let seasonality = require_finite(self.seasonality_r2, "seasonality_r2")?;
        let sharpe = require_finite(self.net_sharpe, "net_sharpe")?;
        let net_t = require_finite(self.net_t_stat, "net_t_stat")?;
        let spanning_t = require_finite(self.spanning_t_stat, "spanning_t_stat")?;
        let crash = require_finite(self.crash_loss_frac, "crash_loss_frac")?;
        let monthly_loss = require_finite(
            self.worst_monthly_period_loss_frac,
            "worst_monthly_period_loss_frac",
        )?;
        let shadow_loss = require_finite(
            self.intramonth_shadow_loss_frac,
            "intramonth_shadow_loss_frac",
        )?;
        let root_conc =
            require_finite(self.max_single_root_pnl_share, "max_single_root_pnl_share")?;

        let mut failed = Vec::new();
        if turnover < 0.0 || turnover > thresholds.max_annualized_turnover {
            failed.push(format!(
                "TURNOVER({turnover:.3} > {:.3})",
                thresholds.max_annualized_turnover
            ));
        }
        if friction < 0.0 || friction > thresholds.max_annualized_friction_bps {
            failed.push(format!(
                "FRICTION({friction:.2}bp > {:.2}bp)",
                thresholds.max_annualized_friction_bps
            ));
        }
        if gap < 0.0 || gap > thresholds.max_single_day_gap_loss_frac {
            failed.push(format!(
                "GAP({gap:.4} > {:.4})",
                thresholds.max_single_day_gap_loss_frac
            ));
        }
        if seasonality < 0.0 || seasonality > thresholds.max_seasonality_r2 {
            failed.push(format!(
                "SEASONALITY({seasonality:.4} > {:.4})",
                thresholds.max_seasonality_r2
            ));
        }
        if sharpe < thresholds.min_net_sharpe {
            failed.push(format!(
                "SHARPE({sharpe:.3} < {:.3})",
                thresholds.min_net_sharpe
            ));
        }
        if net_t < thresholds.min_net_t_stat {
            failed.push(format!(
                "NET_T_STAT({net_t:.3} < {:.3})",
                thresholds.min_net_t_stat
            ));
        }
        if let Some(min_span) = thresholds.min_spanning_t_stat
            && spanning_t < min_span
        {
            failed.push(format!("SPANNING_T_STAT({spanning_t:.3} < {min_span:.3})"));
        }
        if crash < 0.0 || crash > thresholds.max_crash_loss_frac {
            failed.push(format!(
                "CRASH_CAP({crash:.4} > {:.4})",
                thresholds.max_crash_loss_frac
            ));
        }
        if monthly_loss < 0.0 || monthly_loss > thresholds.max_monthly_period_loss_frac {
            failed.push(format!(
                "MONTHLY_PERIOD_LOSS({monthly_loss:.4} > {:.4})",
                thresholds.max_monthly_period_loss_frac
            ));
        }
        if shadow_loss < 0.0 || shadow_loss > thresholds.max_intramonth_shadow_loss_frac {
            failed.push(format!(
                "INTRAMONTH_SHADOW_LOSS({shadow_loss:.4} > {:.4})",
                thresholds.max_intramonth_shadow_loss_frac
            ));
        }
        if root_conc < 0.0 || root_conc > thresholds.max_single_root_pnl_share {
            failed.push(format!(
                "ROOT_CONCENTRATION({root_conc:.4} > {:.4})",
                thresholds.max_single_root_pnl_share
            ));
        }
        for extra in &self.additional_economic_failures {
            let trimmed = extra.trim();
            if !trimmed.is_empty() {
                check_no_bracketed_g6_token(trimmed, "additional_economic_failures")?;
                failed.push(trimmed.to_owned());
            }
        }

        if failed.is_empty() {
            Ok(EconomicEvaluationOutcome {
                verdict: EconomicVerdict::Pass,
                retired: false,
                next_stage_authorized: true,
                failed_economic_gates: failed,
            })
        } else {
            Ok(EconomicEvaluationOutcome {
                verdict: EconomicVerdict::Fail,
                retired: true,
                next_stage_authorized: false,
                failed_economic_gates: failed,
            })
        }
    }
}

/// Single-tagged durable state machine (`rust-code-standard.md` §1 ①).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase")]
pub enum CustodianPhase {
    Sealed {
        prereg_sha256: String,
        scope_max_date_utc: String,
        sealed_utc: String,
    },
    CandidatesRegistered {
        prereg_sha256: String,
        scope_max_date_utc: String,
        candidate_ids: Vec<String>,
        registered_utc: String,
    },
    SingleEvalArmed {
        prereg_sha256: String,
        scope_max_date_utc: String,
        attempt_id: String,
        nonce_sha256: String,
        armed_utc: String,
    },
    SingleEvalReturnsTouched {
        prereg_sha256: String,
        scope_max_date_utc: String,
        attempt_id: String,
        nonce_sha256: String,
        returns_touched_utc: String,
        returns_touched_history_sha256: String,
    },
    Settled {
        attempt_id: String,
        verdict: EconomicVerdict,
        retired: bool,
        failed_economic_gates: Vec<String>,
        next_stage_authorized: bool,
        receipt_sha256: String,
        settled_utc: String,
    },
    AbortedForensicHold {
        incident_id: String,
        reason: String,
        aborted_utc: String,
        incident_manifest_path: String,
        incident_manifest_sha256: String,
        orphan_processes_unresolved: bool,
    },
}

impl CustodianPhase {
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::Sealed { .. } => "Sealed",
            Self::CandidatesRegistered { .. } => "CandidatesRegistered",
            Self::SingleEvalArmed { .. } => "SingleEvalArmed",
            Self::SingleEvalReturnsTouched { .. } => "SingleEvalReturnsTouched",
            Self::Settled { .. } => "Settled",
            Self::AbortedForensicHold { .. } => "AbortedForensicHold",
        }
    }
}

/// Immutable audit event appended inside `custodian_state.json` on each phase transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianAuditEvent {
    pub seq: u64,
    pub timestamp_utc: String,
    pub from_phase: String,
    pub to_phase: String,
    pub detail: String,
}

/// Complete durable custodian record persisted atomically to `custodian_state.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianRecord {
    pub schema_version: String,
    pub program_id: String,
    pub panel_id: String,
    pub data_domain: DataDomainKey,
    pub attempt_id: String,
    pub prereg_sha256: String,
    pub thresholds: EconomicThresholds,
    pub thresholds_sha256: String,
    pub scope_max_date_utc: String,
    pub phase: CustodianPhase,
    pub fence_epoch: u64,
    pub registered_candidates: Vec<CandidateSpec>,
    pub candidates_registration_locked: bool,
    pub consumed_nonce_hashes: BTreeSet<String>,
    pub returns_touched: bool,
    pub returns_touched_utc: Option<String>,
    pub returns_touched_attempt_id: Option<String>,
    pub retired: bool,
    pub next_stage_authorized: bool,
    pub attempt_history_len: u64,
    pub attempt_history_head_sha256: String,
    pub audit_events: Vec<CustodianAuditEvent>,
    pub record_sha256: String,
}

impl CustodianRecord {
    pub fn compute_record_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.record_sha256 = String::new();
        canonical_sha256(&clone)
    }

    pub fn verify_integrity(&self) -> Result<(), CustodianError> {
        if self.schema_version != CUSTODIAN_SCHEMA_VERSION {
            return Err(CustodianError::ContractValidation {
                field: "custodian.schema_version".to_owned(),
                detail: format!("unexpected schema '{}'", self.schema_version),
            });
        }
        validate_sha256_hex(&self.prereg_sha256, "custodian.prereg_sha256")?;
        validate_sha256_hex(&self.thresholds_sha256, "custodian.thresholds_sha256")?;
        validate_sha256_hex(
            &self.attempt_history_head_sha256,
            "custodian.attempt_history_head_sha256",
        )?;
        validate_sha256_hex(&self.record_sha256, "custodian.record_sha256")?;
        if self.attempt_history_len == 0 {
            return Err(CustodianError::ContractValidation {
                field: "custodian.attempt_history_len".to_owned(),
                detail: "sealed custodian_state.json must anchor attempt_history_len >= 1"
                    .to_owned(),
            });
        }
        self.data_domain.validate_canonical()?;
        let scope_dt = validate_utc_rfc3339_ceiling(
            &self.scope_max_date_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "custodian.scope_max_date_utc",
        )?;
        let domain_end = self.data_domain.date_end_naive()?;
        if domain_end > scope_dt.date_naive() {
            return Err(CustodianError::DateCeilingViolation {
                field: "custodian.data_domain.date_end".to_owned(),
                detail: format!(
                    "data_domain.date_end '{domain_end}' exceeds scope_max_date_utc '{}'",
                    self.scope_max_date_utc
                ),
            });
        }
        let actual_thresholds_sha = self.thresholds.compute_sha256()?;
        if actual_thresholds_sha != self.thresholds_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: "custodian.thresholds_sha256".to_owned(),
                expected: self.thresholds_sha256.clone(),
                actual: actual_thresholds_sha,
            });
        }
        let actual = self.compute_record_sha256()?;
        if actual != self.record_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: "custodian_state.json".to_owned(),
                expected: self.record_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Non-forgeable, non-cloneable capability minted ONLY after `mark_returns_touched` durably
/// fsyncs `returns_touched = true` to BOTH `attempt_history.jsonl` and `custodian_state.json` (`Repair #2`).
#[derive(Debug)]
pub struct ReturnsAccessToken {
    program_id: String,
    panel_id: String,
    attempt_id: String,
    returns_touched_utc: String,
    history_entry_sha256: String,
}

impl ReturnsAccessToken {
    pub fn program_id(&self) -> &str {
        &self.program_id
    }

    pub fn panel_id(&self) -> &str {
        &self.panel_id
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub fn returns_touched_utc(&self) -> &str {
        &self.returns_touched_utc
    }

    pub fn history_entry_sha256(&self) -> &str {
        &self.history_entry_sha256
    }
}

/// Signed settlement receipt persisted atomically on clean economic `Pass` or `Fail` (`Repair #1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettledReceipt {
    pub schema_version: String,
    pub program_id: String,
    pub panel_id: String,
    pub data_domain: DataDomainKey,
    pub attempt_id: String,
    pub prereg_sha256: String,
    pub thresholds_sha256: String,
    pub candidate_ids: Vec<String>,
    pub verdict: EconomicVerdict,
    pub retired: bool,
    pub next_stage_authorized: bool,
    pub failed_economic_gates: Vec<String>,
    pub runtime_integrity: RuntimeIntegritySnapshot,
    pub runtime_proof_sha256: String,
    pub economic_kill_switches: EconomicKillSwitches,
    pub economic_thresholds: EconomicThresholds,
    pub summary: String,
    pub settled_utc: String,
    pub receipt_sha256: String,
}

impl SettledReceipt {
    pub fn compute_receipt_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.receipt_sha256 = String::new();
        canonical_sha256(&clone)
    }

    /// Verify receipt schema, canonical self-digest (`receipt_sha256`), locked thresholds digest
    /// (`thresholds_sha256`), canonical `data_domain`, runtime proof binding
    /// (`runtime_proof_sha256`), clean `RuntimeIntegritySnapshot` (including `probe_kind`), and
    /// verdict/retirement parity.
    pub fn verify_integrity(&self) -> Result<(), CustodianError> {
        if self.schema_version != SETTLED_RECEIPT_SCHEMA_VERSION {
            return Err(CustodianError::ContractValidation {
                field: "settled_receipt.schema_version".to_owned(),
                detail: format!("unexpected schema '{}'", self.schema_version),
            });
        }
        self.data_domain.validate_canonical()?;
        check_builtin_permanent_retirements(&self.data_domain)?;
        validate_sha256_hex(&self.prereg_sha256, "settled_receipt.prereg_sha256")?;
        validate_sha256_hex(&self.thresholds_sha256, "settled_receipt.thresholds_sha256")?;
        validate_sha256_hex(
            &self.runtime_proof_sha256,
            "settled_receipt.runtime_proof_sha256",
        )?;
        validate_sha256_hex(&self.receipt_sha256, "settled_receipt.receipt_sha256")?;
        check_no_bracketed_g6_token(&self.summary, "settled_receipt.summary")?;

        let actual_thresholds_sha = self.economic_thresholds.compute_sha256()?;
        if actual_thresholds_sha != self.thresholds_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: "settled_receipt.thresholds_sha256".to_owned(),
                expected: self.thresholds_sha256.clone(),
                actual: actual_thresholds_sha,
            });
        }

        let actual_receipt_sha = self.compute_receipt_sha256()?;
        if actual_receipt_sha != self.receipt_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: "settled_receipt".to_owned(),
                expected: self.receipt_sha256.clone(),
                actual: actual_receipt_sha,
            });
        }

        let actual_proof_sha = canonical_sha256(&self.runtime_integrity)?;
        if actual_proof_sha != self.runtime_proof_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: "settled_receipt.runtime_proof_sha256".to_owned(),
                expected: self.runtime_proof_sha256.clone(),
                actual: actual_proof_sha,
            });
        }

        if let Err((invariant, detail)) = self.runtime_integrity.check_all_clean() {
            return Err(CustodianError::ContractValidation {
                field: "settled_receipt.runtime_integrity".to_owned(),
                detail: format!("runtime integrity invariant {invariant} failed: {detail}"),
            });
        }
        #[cfg(not(any(test, feature = "test-mocks")))]
        if let Err((invariant, detail)) = self.runtime_integrity.require_production_probe() {
            return Err(CustodianError::ContractValidation {
                field: "settled_receipt.runtime_integrity".to_owned(),
                detail: format!("runtime integrity invariant {invariant} failed: {detail}"),
            });
        }

        let expected_outcome = self
            .economic_kill_switches
            .evaluate(&self.economic_thresholds)?;
        if self.verdict != expected_outcome.verdict
            || self.retired != expected_outcome.retired
            || self.next_stage_authorized != expected_outcome.next_stage_authorized
            || self.failed_economic_gates != expected_outcome.failed_economic_gates
        {
            return Err(CustodianError::ContractValidation {
                field: "settled_receipt.verdict".to_owned(),
                detail: format!(
                    "recorded verdict/flags ({:?}, retired={}, next_stage={}) do not match evaluated economics ({:?}, retired={}, next_stage={})",
                    self.verdict,
                    self.retired,
                    self.next_stage_authorized,
                    expected_outcome.verdict,
                    expected_outcome.retired,
                    expected_outcome.next_stage_authorized
                ),
            });
        }
        Ok(())
    }
}

/// Configuration for a `PreregCustodian` instance, defaulting `attempt_history_path` to
/// `DEFAULT_ATTEMPT_HISTORY_PATH`. In production builds `attempt_history_path` is private and
/// immutable so caller code cannot point a custodian at a fresh ledger (`P1-A`).
#[derive(Debug, Clone)]
pub struct CustodianConfig {
    pub program_id: String,
    pub panel_id: String,
    pub ledger_dir: PathBuf,
    attempt_history_path: PathBuf,
    pub incident_dir: PathBuf,
    pub workspace_root: PathBuf,
    pub min_free_virt_bytes: u64,
    pub owner: ProcessIdentity,
    pub lock_timeout: Duration,
}

impl CustodianConfig {
    pub fn new(
        program_id: impl Into<String>,
        panel_id: impl Into<String>,
        ledger_dir: impl Into<PathBuf>,
        workspace_root: impl Into<PathBuf>,
        owner: ProcessIdentity,
    ) -> Self {
        let ledger_dir = ledger_dir.into();
        let incident_dir = ledger_dir.join("incidents");
        Self {
            program_id: program_id.into(),
            panel_id: panel_id.into(),
            ledger_dir,
            attempt_history_path: PathBuf::from(DEFAULT_ATTEMPT_HISTORY_PATH),
            incident_dir,
            workspace_root: workspace_root.into(),
            min_free_virt_bytes: DEFAULT_MIN_FREE_VIRT_BYTES,
            owner,
            lock_timeout: Duration::from_secs(5),
        }
    }

    pub fn attempt_history_path(&self) -> &Path {
        &self.attempt_history_path
    }

    #[cfg(any(test, feature = "test-mocks"))]
    pub fn with_attempt_history_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.attempt_history_path = path.into();
        self
    }

    pub fn with_incident_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.incident_dir = dir.into();
        self
    }

    pub fn with_min_free_virt_bytes(mut self, bytes: u64) -> Self {
        self.min_free_virt_bytes = bytes;
        self
    }

    pub fn custodian_state_path(&self) -> PathBuf {
        self.ledger_dir.join("custodian_state.json")
    }

    pub fn trials_ledger_path(&self) -> PathBuf {
        self.ledger_dir.join("trials_v7.jsonl")
    }

    fn validate(&self) -> Result<(), CustodianError> {
        if self.program_id.trim().is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "program_id".to_owned(),
                detail: "program_id must be non-empty".to_owned(),
            });
        }
        if self.panel_id.trim().is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "panel_id".to_owned(),
                detail: "panel_id must be non-empty".to_owned(),
            });
        }
        check_no_bracketed_g6_token(&self.program_id, "program_id")?;
        check_no_bracketed_g6_token(&self.panel_id, "panel_id")?;
        self.owner.validate("custodian_config.owner")?;
        guard_non_sealed_path(&self.ledger_dir)?;
        guard_non_sealed_path(&self.attempt_history_path)?;
        guard_non_sealed_path(&self.incident_dir)?;
        guard_non_sealed_path(&self.workspace_root)?;
        Ok(())
    }
}

/// Request parameters for `PreregCustodian::seal_or_reseal` (`P1-1` + `P1-3`).
#[derive(Debug, Clone)]
pub struct SealRequest {
    pub attempt_id: String,
    pub prereg_sha256: String,
    pub data_domain: DataDomainKey,
    pub thresholds: EconomicThresholds,
    pub scope_max_date_utc: DateTime<Utc>,
    pub now_utc: DateTime<Utc>,
}

/// Forward-return file payload opened through `PreregCustodian::open_forward_returns` with date
/// bounds derived directly from the opened file bytes (`P1-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedForwardReturns {
    pub bytes: Vec<u8>,
    pub min_date_observed: NaiveDate,
    pub max_date_observed: NaiveDate,
    pub max_date_observed_utc: DateTime<Utc>,
    pub date_token_count: usize,
    pub file_sha256: String,
}

/// Request parameters for `PreregCustodian::arm_single_evaluation`.
#[derive(Debug, Clone)]
pub struct ArmRequest {
    pub one_shot_nonce: String,
    pub now_utc: DateTime<Utc>,
}

/// Request parameters for `PreregCustodian::settle_evaluation`.
#[derive(Debug, Clone)]
pub struct SettleRequest {
    pub receipt_out_path: PathBuf,
    pub summary: String,
    pub now_utc: DateTime<Utc>,
}

/// THERMO-WORLD v7 Rank 0 Preregistration Custodian enforcing all six structural harness repairs.
pub struct PreregCustodian {
    config: CustodianConfig,
    history: AttemptHistoryLedger,
    trials: TrialsLedger,
    record: CustodianRecord,
}

struct PreflightContext<'a> {
    attempt_id: &'a str,
    data_domain: DataDomainKey,
    thresholds: Option<EconomicThresholds>,
    thresholds_sha256: Option<String>,
    now_utc: DateTime<Utc>,
}

fn normalize_dir_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let mut norm = if cfg!(windows) {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_owned()
    };
    if !norm.ends_with('/') {
        norm.push('/');
    }
    norm
}

fn normalize_file_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    if cfg!(windows) {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_owned()
    }
}

fn peek_state_domain_for_open_preflight(state_path: &Path) -> DataDomainKey {
    if let Ok(raw) = fs::read_to_string(state_path)
        && let Ok(record) = serde_json::from_str::<CustodianRecord>(&raw)
        && let Ok(canon) = record.data_domain.canonicalized()
    {
        return canon;
    }
    DataDomainKey::open_preflight_unknown()
}

impl PreregCustodian {
    fn preflight_host_memory(
        config: &CustodianConfig,
        ctx: PreflightContext<'_>,
        host_probe: &dyn HostResourceProbe,
        history: &AttemptHistoryLedger,
        inspector: &dyn ProcessInspector,
    ) -> Result<(), CustodianError> {
        if let Err((_invariant, detail)) = validate_probe_kind(host_probe.probe_kind()) {
            return Err(CustodianError::HostProbeFailed { detail });
        }
        let sample = host_probe.sample_host_resources(std::process::id())?;
        if sample.free_virt_bytes < config.min_free_virt_bytes {
            let reason = format!(
                "FreeVirtualMemory {} bytes < required minimum {} bytes before opening custodian",
                sample.free_virt_bytes, config.min_free_virt_bytes
            );
            let seed = format!(
                "PCA|{}|{}|{}|{}|{}",
                config.program_id,
                config.panel_id,
                ctx.attempt_id,
                format_utc_rfc3339(ctx.now_utc),
                sample.free_virt_bytes
            );
            let incident_id = format!("PCA-{}", &sha256_hex(seed.as_bytes())[..16]);
            let state_path = config.custodian_state_path();
            let trials_path = config.trials_ledger_path();
            let archived = write_incident_manifest(&IncidentArchiveInput {
                incident_id: &incident_id,
                incident_kind: IncidentKind::PreCustodianAbort,
                created_utc: ctx.now_utc,
                program_id: &config.program_id,
                panel_id: &config.panel_id,
                attempt_id: ctx.attempt_id,
                reason: &reason,
                workspace_root: &config.workspace_root,
                incident_dir: &config.incident_dir,
                custodian_state_path: &state_path,
                trials_ledger_path: &trials_path,
                attempt_history_path: history.path(),
            })?;
            let _ = history.append_event(
                NewAttemptHistoryEvent {
                    timestamp_utc: ctx.now_utc,
                    program_id: config.program_id.clone(),
                    panel_id: config.panel_id.clone(),
                    data_domain: ctx.data_domain,
                    attempt_id: ctx.attempt_id.to_owned(),
                    event_kind: AttemptHistoryEventKind::PreCustodianAbort,
                    returns_touched: false,
                    retired: false,
                    prereg_sha256: None,
                    thresholds: ctx.thresholds,
                    thresholds_sha256: ctx.thresholds_sha256,
                    candidate_ids: Vec::new(),
                    verdict: None,
                    failed_economic_gates: Vec::new(),
                    incident_id: Some(incident_id.clone()),
                    incident_manifest_sha256: Some(archived.manifest.manifest_sha256.clone()),
                    detail: reason.clone(),
                },
                &config.owner,
                inspector,
            )?;
            return Err(CustodianError::PreCustodianAbort {
                incident_id,
                reason,
                manifest_path: archived.manifest_path,
            });
        }
        Ok(())
    }

    /// Seal a new or pre-return re-sealed evaluation attempt (`Repair #3`, `#4`, `#5` + `P1-1`..`P1-4`).
    ///
    /// 1. Validates `EconomicThresholds` (`P1-1`), canonical `DataDomainKey` (`P1-3`), and
    ///    `scope_max_date_utc <= 2025-12-31T23:59:59Z` (`G6_APPROVED = FALSE`).
    /// 2. Measures live host `FreeVirtualMemory` BEFORE opening custodian (`PreCustodianAbort` +
    ///    Repair #5 incident manifest if `< min_free_virt_bytes`).
    /// 3. Verifies `attempt_history.jsonl` hash-chain + companion anchor integrity, enforces
    ///    compiled-in v6 `P0-8` permanent retirements, and HARD-BLOCKS any re-seal if ANY prior
    ///    entry matching `(program_id, panel_id)` OR overlapping canonical `DataDomainKey`
    ///    recorded `returns_touched == true` or `retired == true` — even if `ledger_dir` was
    ///    deleted, renamed, or replaced!
    /// 4. Cryptographically seals `thresholds`, `thresholds_sha256`, `data_domain`, and ledger
    ///    anchor `(attempt_history_len, attempt_history_head_sha256)` into `custodian_state.json`.
    pub fn seal_or_reseal(
        config: CustodianConfig,
        req: &SealRequest,
        host_probe: &dyn HostResourceProbe,
        inspector: &dyn ProcessInspector,
    ) -> Result<Self, CustodianError> {
        config.validate()?;
        if req.attempt_id.trim().is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "attempt_id".to_owned(),
                detail: "attempt_id must be non-empty".to_owned(),
            });
        }
        check_no_bracketed_g6_token(&req.attempt_id, "attempt_id")?;
        validate_sha256_hex(&req.prereg_sha256, "seal_request.prereg_sha256")?;
        let scope_dt = validate_utc_datetime_ceiling(
            req.scope_max_date_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "seal_request.scope_max_date_utc",
        )?;
        let canonical_domain = req.data_domain.canonicalized()?;
        let domain_end = canonical_domain.date_end_naive()?;
        if domain_end > scope_dt.date_naive() {
            return Err(CustodianError::DateCeilingViolation {
                field: "seal_request.data_domain.date_end".to_owned(),
                detail: format!(
                    "data_domain.date_end '{domain_end}' exceeds scope_max_date_utc '{}'",
                    format_utc_rfc3339(scope_dt)
                ),
            });
        }
        req.thresholds.validate()?;
        let thresholds_sha256 = req.thresholds.compute_sha256()?;

        let history = AttemptHistoryLedger::new(&config.attempt_history_path)?;
        let trials = TrialsLedger::new(config.trials_ledger_path())?;

        // Repair #4 + #5: Fail closed BEFORE opening custodian if FreeVirtualMemory is insufficient.
        Self::preflight_host_memory(
            &config,
            PreflightContext {
                attempt_id: &req.attempt_id,
                data_domain: canonical_domain.clone(),
                thresholds: Some(req.thresholds.clone()),
                thresholds_sha256: Some(thresholds_sha256.clone()),
                now_utc: req.now_utc,
            },
            host_probe,
            &history,
            inspector,
        )?;

        // Repair #3 + P1-3: Inspect cross-reseal attempt_history.jsonl + anchor + built-in v6 P0-8.
        let _ = history.check_reseal_allowed(
            &config.program_id,
            &config.panel_id,
            &canonical_domain,
            &req.attempt_id,
        )?;

        // Refuse to silently clobber an existing custodian_state.json in the same ledger_dir.
        let state_path = config.custodian_state_path();
        if state_path.exists() {
            return Err(CustodianError::StateTransitionDenied {
                from_state: "ExistingState".to_owned(),
                action: "seal_or_reseal".to_owned(),
                reason: format!(
                    "custodian state file '{}' already exists; open it or use a clean pre-return ledger dir",
                    state_path.display()
                ),
            });
        }

        let scope_str = format_utc_rfc3339(scope_dt);
        let sealed_str = format_utc_rfc3339(req.now_utc);

        let seal_entry = history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: req.now_utc,
                program_id: config.program_id.clone(),
                panel_id: config.panel_id.clone(),
                data_domain: canonical_domain.clone(),
                attempt_id: req.attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::Seal,
                returns_touched: false,
                retired: false,
                prereg_sha256: Some(req.prereg_sha256.clone()),
                thresholds: Some(req.thresholds.clone()),
                thresholds_sha256: Some(thresholds_sha256.clone()),
                candidate_ids: Vec::new(),
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: format!(
                    "sealed prereg {} thresholds={} domain={} scope_max={scope_str}",
                    req.prereg_sha256,
                    thresholds_sha256,
                    canonical_domain.summary_label()
                ),
            },
            &config.owner,
            inspector,
        )?;

        let lock = CustodianLockGuard::acquire(
            &state_path,
            &config.owner,
            req.now_utc,
            inspector,
            config.lock_timeout,
            60,
        )?;
        let mut record = CustodianRecord {
            schema_version: CUSTODIAN_SCHEMA_VERSION.to_owned(),
            program_id: config.program_id.clone(),
            panel_id: config.panel_id.clone(),
            data_domain: canonical_domain,
            attempt_id: req.attempt_id.clone(),
            prereg_sha256: req.prereg_sha256.clone(),
            thresholds: req.thresholds.clone(),
            thresholds_sha256,
            scope_max_date_utc: scope_str.clone(),
            phase: CustodianPhase::Sealed {
                prereg_sha256: req.prereg_sha256.clone(),
                scope_max_date_utc: scope_str,
                sealed_utc: sealed_str.clone(),
            },
            fence_epoch: lock.fence_epoch(),
            registered_candidates: Vec::new(),
            candidates_registration_locked: false,
            consumed_nonce_hashes: BTreeSet::new(),
            returns_touched: false,
            returns_touched_utc: None,
            returns_touched_attempt_id: None,
            retired: false,
            next_stage_authorized: false,
            attempt_history_len: seal_entry.seq,
            attempt_history_head_sha256: seal_entry.entry_sha256,
            audit_events: vec![CustodianAuditEvent {
                seq: 1,
                timestamp_utc: sealed_str,
                from_phase: "None".to_owned(),
                to_phase: "Sealed".to_owned(),
                detail: format!("sealed attempt '{}'", req.attempt_id),
            }],
            record_sha256: String::new(),
        };
        record.record_sha256 = record.compute_record_sha256()?;
        let _ = atomic_write_json(&state_path, &record)?;
        drop(lock);

        Ok(Self {
            config,
            history,
            trials,
            record,
        })
    }

    /// Open an existing custodian after enforcing the pre-custodian `FreeVirtualMemory` guard
    /// and verifying `custodian_state.json`, `attempt_history.jsonl`, its companion anchor,
    /// and state-to-ledger anchor consistency.
    pub fn open(
        config: CustodianConfig,
        now_utc: DateTime<Utc>,
        host_probe: &dyn HostResourceProbe,
        inspector: &dyn ProcessInspector,
    ) -> Result<Self, CustodianError> {
        config.validate()?;
        let history = AttemptHistoryLedger::new(&config.attempt_history_path)?;
        let trials = TrialsLedger::new(config.trials_ledger_path())?;

        // Check host memory BEFORE opening custodian state (`Repair #4` + `#5`).
        let peeked_domain = peek_state_domain_for_open_preflight(&config.custodian_state_path());
        Self::preflight_host_memory(
            &config,
            PreflightContext {
                attempt_id: "OPEN_PREFLIGHT",
                data_domain: peeked_domain,
                thresholds: None,
                thresholds_sha256: None,
                now_utc,
            },
            host_probe,
            &history,
            inspector,
        )?;

        Self::load_verified_inner(config, history, trials)
    }

    /// Read-only verified load (for forensic inspection without mutating host state).
    pub fn load_for_audit(config: CustodianConfig) -> Result<Self, CustodianError> {
        config.validate()?;
        let history = AttemptHistoryLedger::new(&config.attempt_history_path)?;
        let trials = TrialsLedger::new(config.trials_ledger_path())?;
        Self::load_verified_inner(config, history, trials)
    }

    fn load_verified_inner(
        config: CustodianConfig,
        history: AttemptHistoryLedger,
        trials: TrialsLedger,
    ) -> Result<Self, CustodianError> {
        let history_entries = history.verify_and_read_all()?;
        let _ = trials.verify_and_read_all()?;

        let state_path = config.custodian_state_path();
        let raw = fs::read_to_string(&state_path).map_err(|e| CustodianError::Io {
            path: state_path.display().to_string(),
            message: e.to_string(),
        })?;
        let record: CustodianRecord =
            serde_json::from_str(&raw).map_err(|e| CustodianError::Json(e.to_string()))?;
        record.verify_integrity()?;
        check_builtin_permanent_retirements(&record.data_domain)?;
        if record.program_id != config.program_id || record.panel_id != config.panel_id {
            return Err(CustodianError::ContractValidation {
                field: "custodian_state".to_owned(),
                detail: format!(
                    "state file belongs to ({}, {}), expected ({}, {})",
                    record.program_id, record.panel_id, config.program_id, config.panel_id
                ),
            });
        }

        // P1-3: Verify custodian_state.json ledger anchor consistency against verified attempt_history.jsonl.
        let anchored_idx =
            usize::try_from(record.attempt_history_len.saturating_sub(1)).map_err(|_| {
                CustodianError::AttemptHistoryTampered {
                    path: history.path().display().to_string(),
                    line: 0,
                    detail: "anchored attempt_history_len index overflow".to_owned(),
                }
            })?;
        match history_entries.get(anchored_idx) {
            Some(anchored_entry)
                if anchored_entry.seq == record.attempt_history_len
                    && anchored_entry.entry_sha256 == record.attempt_history_head_sha256 => {}
            Some(anchored_entry) => {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: history.path().display().to_string(),
                    line: anchored_idx + 1,
                    detail: format!(
                        "custodian_state.json anchor mismatch at seq {}: expected {}, found {}",
                        record.attempt_history_len,
                        record.attempt_history_head_sha256,
                        anchored_entry.entry_sha256
                    ),
                });
            }
            None => {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: history.path().display().to_string(),
                    line: history_entries.len(),
                    detail: format!(
                        "attempt_history.jsonl length {} is shorter than custodian_state.json anchor len {} (head {})",
                        history_entries.len(),
                        record.attempt_history_len,
                        record.attempt_history_head_sha256
                    ),
                });
            }
        }

        Ok(Self {
            config,
            history,
            trials,
            record,
        })
    }

    pub fn phase(&self) -> &CustodianPhase {
        &self.record.phase
    }

    pub fn record(&self) -> &CustodianRecord {
        &self.record
    }

    pub fn config(&self) -> &CustodianConfig {
        &self.config
    }

    fn ensure_not_forensic_hold(&self) -> Result<(), CustodianError> {
        if let CustodianPhase::AbortedForensicHold {
            incident_id,
            reason,
            ..
        } = &self.record.phase
        {
            return Err(CustodianError::ForensicHoldActive {
                incident_id: incident_id.clone(),
                reason: reason.clone(),
            });
        }
        Ok(())
    }

    fn push_audit_event(
        &mut self,
        now_utc: DateTime<Utc>,
        from_phase: &str,
        to_phase: &str,
        detail: impl Into<String>,
    ) {
        let seq = (self.record.audit_events.len() as u64).saturating_add(1);
        self.record.audit_events.push(CustodianAuditEvent {
            seq,
            timestamp_utc: format_utc_rfc3339(now_utc),
            from_phase: from_phase.to_owned(),
            to_phase: to_phase.to_owned(),
            detail: detail.into(),
        });
    }

    fn persist_state_atomic(
        &mut self,
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
    ) -> Result<(), CustodianError> {
        let state_path = self.config.custodian_state_path();
        let lock = CustodianLockGuard::acquire(
            &state_path,
            &self.config.owner,
            now_utc,
            inspector,
            self.config.lock_timeout,
            60,
        )?;
        self.record.fence_epoch = self
            .record
            .fence_epoch
            .max(lock.fence_epoch())
            .saturating_add(1);
        self.record.record_sha256 = self.record.compute_record_sha256()?;
        let _ = atomic_write_json(&state_path, &self.record)?;
        Ok(())
    }

    /// Repair #6 — Pre-Return Batch Candidate Registration (`Sealed -> CandidatesRegistered`).
    ///
    /// Enforces `1 <= candidates.len() <= 2` (exact 1 `Primary` + at most 1 `NestedChallenger`),
    /// unique candidate IDs, valid 64-hex `spec_sha256`, appends ALL candidate intent records to
    /// `trials_v7.jsonl` + `attempt_history.jsonl`, and locks registration permanently for the attempt.
    /// Any attempt to register candidates after `returns_touched == true` or after registration lock
    /// fails closed with `CustodianError::PostReturnRegistrationDenied`.
    pub fn register_all_candidates_pre_return(
        &mut self,
        candidates: &[CandidateSpec],
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
    ) -> Result<Vec<TrialCandidateIntentEntry>, CustodianError> {
        self.ensure_not_forensic_hold()?;

        if self.record.returns_touched || self.record.candidates_registration_locked {
            return Err(CustodianError::PostReturnRegistrationDenied {
                detail: format!(
                    "candidate registration denied in phase {} (returns_touched={}, locked={})",
                    self.record.phase.variant_name(),
                    self.record.returns_touched,
                    self.record.candidates_registration_locked
                ),
            });
        }

        let (prereg_sha, scope_max_date_utc) = match &self.record.phase {
            CustodianPhase::Sealed {
                prereg_sha256,
                scope_max_date_utc,
                ..
            } => (prereg_sha256.clone(), scope_max_date_utc.clone()),
            other => {
                return Err(CustodianError::StateTransitionDenied {
                    from_state: other.variant_name().to_owned(),
                    action: "register_all_candidates_pre_return".to_owned(),
                    reason: "batch candidate registration is only allowed from Sealed phase"
                        .to_owned(),
                });
            }
        };

        if candidates.is_empty() || candidates.len() > 2 {
            return Err(CustodianError::InvalidCandidateBatch {
                detail: format!(
                    "expected 1..=2 candidates (1 primary + at most 1 nested challenger), got {}",
                    candidates.len()
                ),
            });
        }

        let mut primary_count = 0_usize;
        let mut challenger_count = 0_usize;
        let mut seen_ids = BTreeSet::new();
        let mut candidate_ids = Vec::with_capacity(candidates.len());
        for cand in candidates {
            let trimmed_id = cand.candidate_id.trim();
            if trimmed_id.is_empty() || trimmed_id != cand.candidate_id {
                return Err(CustodianError::InvalidCandidateBatch {
                    detail: format!("invalid candidate_id '{}'", cand.candidate_id),
                });
            }
            check_no_bracketed_g6_token(trimmed_id, "candidate_id")?;
            if cand.description.trim().is_empty() {
                return Err(CustodianError::InvalidCandidateBatch {
                    detail: format!("candidate '{trimmed_id}' has empty description"),
                });
            }
            check_no_bracketed_g6_token(&cand.description, "candidate.description")?;
            validate_sha256_hex(&cand.spec_sha256, "candidate.spec_sha256").map_err(|e| {
                CustodianError::InvalidCandidateBatch {
                    detail: format!("candidate '{trimmed_id}' invalid spec_sha256: {e}"),
                }
            })?;
            if !seen_ids.insert(trimmed_id.to_owned()) {
                return Err(CustodianError::InvalidCandidateBatch {
                    detail: format!("duplicate candidate_id '{trimmed_id}' in batch"),
                });
            }
            match cand.role {
                CandidateRole::Primary => primary_count += 1,
                CandidateRole::NestedChallenger => challenger_count += 1,
            }
            candidate_ids.push(trimmed_id.to_owned());
        }
        if primary_count != 1 || challenger_count > 1 {
            return Err(CustodianError::InvalidCandidateBatch {
                detail: format!(
                    "batch must contain exact 1 Primary and at most 1 NestedChallenger (got primary={primary_count}, nested_challenger={challenger_count})"
                ),
            });
        }

        let entries = self.trials.append_candidate_batch(
            &AppendCandidateBatchRequest {
                program_id: &self.record.program_id,
                panel_id: &self.record.panel_id,
                attempt_id: &self.record.attempt_id,
                prereg_sha256: &prereg_sha,
                candidates,
                now_utc,
                owner: &self.config.owner,
            },
            inspector,
        )?;

        let hist_entry = self.history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: now_utc,
                program_id: self.record.program_id.clone(),
                panel_id: self.record.panel_id.clone(),
                data_domain: self.record.data_domain.clone(),
                attempt_id: self.record.attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::CandidatesRegistered,
                returns_touched: false,
                retired: false,
                prereg_sha256: Some(prereg_sha.clone()),
                thresholds: Some(self.record.thresholds.clone()),
                thresholds_sha256: Some(self.record.thresholds_sha256.clone()),
                candidate_ids: candidate_ids.clone(),
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: format!(
                    "batch-registered {} candidates pre-return: {:?}",
                    candidate_ids.len(),
                    candidate_ids
                ),
            },
            &self.config.owner,
            inspector,
        )?;

        self.record.attempt_history_len = hist_entry.seq;
        self.record.attempt_history_head_sha256 = hist_entry.entry_sha256;
        self.record.registered_candidates = candidates.to_vec();
        self.record.candidates_registration_locked = true;
        self.record.phase = CustodianPhase::CandidatesRegistered {
            prereg_sha256: prereg_sha,
            scope_max_date_utc,
            candidate_ids: candidate_ids.clone(),
            registered_utc: format_utc_rfc3339(now_utc),
        };
        self.push_audit_event(
            now_utc,
            "Sealed",
            "CandidatesRegistered",
            format!("locked pre-return candidate batch {:?}", candidate_ids),
        );
        self.persist_state_atomic(now_utc, inspector)?;
        Ok(entries)
    }

    /// Arm single evaluation run (`CandidatesRegistered -> SingleEvalArmed`) burning a one-shot nonce.
    pub fn arm_single_evaluation(
        &mut self,
        req: &ArmRequest,
        inspector: &dyn ProcessInspector,
    ) -> Result<(), CustodianError> {
        self.ensure_not_forensic_hold()?;

        if !self.record.candidates_registration_locked
            || self.record.registered_candidates.is_empty()
        {
            return Err(CustodianError::CandidatesNotRegistered {
                action: "arm_single_evaluation".to_owned(),
            });
        }

        let (prereg_sha, scope_max_date_utc) = match &self.record.phase {
            CustodianPhase::CandidatesRegistered {
                prereg_sha256,
                scope_max_date_utc,
                ..
            } => (prereg_sha256.clone(), scope_max_date_utc.clone()),
            CustodianPhase::SingleEvalArmed { .. }
            | CustodianPhase::SingleEvalReturnsTouched { .. } => {
                let reason = format!(
                    "duplicate arm_single_evaluation attempted while in phase {}",
                    self.record.phase.variant_name()
                );
                let _ =
                    self.abort_to_forensic_hold(reason.clone(), false, req.now_utc, inspector)?;
                return Err(CustodianError::NonceViolation { detail: reason });
            }
            other => {
                return Err(CustodianError::StateTransitionDenied {
                    from_state: other.variant_name().to_owned(),
                    action: "arm_single_evaluation".to_owned(),
                    reason: "arming requires CandidatesRegistered phase".to_owned(),
                });
            }
        };

        if req.one_shot_nonce.len() < 16 {
            return Err(CustodianError::NonceViolation {
                detail: "one_shot_nonce must be at least 16 characters".to_owned(),
            });
        }
        let nonce_sha256 = sha256_hex(req.one_shot_nonce.as_bytes());
        if self.record.consumed_nonce_hashes.contains(&nonce_sha256) {
            let reason = "one_shot_nonce replay detected during arm_single_evaluation".to_owned();
            let _ = self.abort_to_forensic_hold(reason.clone(), false, req.now_utc, inspector)?;
            return Err(CustodianError::NonceViolation { detail: reason });
        }

        let cand_ids: Vec<String> = self
            .record
            .registered_candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect();
        let hist_entry = self.history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: req.now_utc,
                program_id: self.record.program_id.clone(),
                panel_id: self.record.panel_id.clone(),
                data_domain: self.record.data_domain.clone(),
                attempt_id: self.record.attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::ArmEvaluation,
                returns_touched: false,
                retired: false,
                prereg_sha256: Some(prereg_sha.clone()),
                thresholds: Some(self.record.thresholds.clone()),
                thresholds_sha256: Some(self.record.thresholds_sha256.clone()),
                candidate_ids: cand_ids,
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: format!("armed evaluation with burned nonce {nonce_sha256}"),
            },
            &self.config.owner,
            inspector,
        )?;

        self.record.attempt_history_len = hist_entry.seq;
        self.record.attempt_history_head_sha256 = hist_entry.entry_sha256;
        self.record
            .consumed_nonce_hashes
            .insert(nonce_sha256.clone());
        self.record.phase = CustodianPhase::SingleEvalArmed {
            prereg_sha256: prereg_sha,
            scope_max_date_utc,
            attempt_id: self.record.attempt_id.clone(),
            nonce_sha256,
            armed_utc: format_utc_rfc3339(req.now_utc),
        };
        self.push_audit_event(
            req.now_utc,
            "CandidatesRegistered",
            "SingleEvalArmed",
            format!("armed attempt '{}'", self.record.attempt_id),
        );
        self.persist_state_atomic(req.now_utc, inspector)?;
        Ok(())
    }

    /// Repair #2 — Durably persist `returns_touched = true` to BOTH `attempt_history.jsonl` (fsync)
    /// AND `custodian_state.json` (atomic temp + fsync + rename) BEFORE minting `ReturnsAccessToken`.
    pub fn mark_returns_touched(
        &mut self,
        attempt_id: &str,
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
    ) -> Result<ReturnsAccessToken, CustodianError> {
        self.ensure_not_forensic_hold()?;
        check_builtin_permanent_retirements(&self.record.data_domain)?;

        if !self.record.candidates_registration_locked
            || self.record.registered_candidates.is_empty()
        {
            return Err(CustodianError::CandidatesNotRegistered {
                action: "mark_returns_touched".to_owned(),
            });
        }

        let (prereg_sha, scope_max_date_utc, armed_attempt_id, nonce_sha256) =
            match &self.record.phase {
                CustodianPhase::SingleEvalArmed {
                    prereg_sha256,
                    scope_max_date_utc,
                    attempt_id: armed_id,
                    nonce_sha256,
                    ..
                } => (
                    prereg_sha256.clone(),
                    scope_max_date_utc.clone(),
                    armed_id.clone(),
                    nonce_sha256.clone(),
                ),
                other => {
                    return Err(CustodianError::StateTransitionDenied {
                        from_state: other.variant_name().to_owned(),
                        action: "mark_returns_touched".to_owned(),
                        reason: "mark_returns_touched requires SingleEvalArmed phase".to_owned(),
                    });
                }
            };

        if attempt_id != armed_attempt_id {
            return Err(CustodianError::StateTransitionDenied {
                from_state: "SingleEvalArmed".to_owned(),
                action: "mark_returns_touched".to_owned(),
                reason: format!(
                    "attempt_id mismatch: expected '{armed_attempt_id}', got '{attempt_id}'"
                ),
            });
        }

        let cand_ids: Vec<String> = self
            .record
            .registered_candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect();

        // STEP 1 (crash-safe order): Append & fsync ReturnsTouched to cross-reseal attempt_history.jsonl FIRST!
        let hist_entry = self.history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: now_utc,
                program_id: self.record.program_id.clone(),
                panel_id: self.record.panel_id.clone(),
                data_domain: self.record.data_domain.clone(),
                attempt_id: armed_attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::ReturnsTouched,
                returns_touched: true,
                retired: false,
                prereg_sha256: Some(prereg_sha.clone()),
                thresholds: Some(self.record.thresholds.clone()),
                thresholds_sha256: Some(self.record.thresholds_sha256.clone()),
                candidate_ids: cand_ids,
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: "persisted returns_touched=true prior to first forward return read"
                    .to_owned(),
            },
            &self.config.owner,
            inspector,
        )?;

        // STEP 2: Atomically write & fsync custodian_state.json BEFORE returning token!
        let touched_utc = format_utc_rfc3339(now_utc);
        self.record.attempt_history_len = hist_entry.seq;
        self.record.attempt_history_head_sha256 = hist_entry.entry_sha256.clone();
        self.record.returns_touched = true;
        self.record.returns_touched_utc = Some(touched_utc.clone());
        self.record.returns_touched_attempt_id = Some(armed_attempt_id.clone());
        self.record.phase = CustodianPhase::SingleEvalReturnsTouched {
            prereg_sha256: prereg_sha,
            scope_max_date_utc,
            attempt_id: armed_attempt_id.clone(),
            nonce_sha256,
            returns_touched_utc: touched_utc.clone(),
            returns_touched_history_sha256: hist_entry.entry_sha256.clone(),
        };
        self.push_audit_event(
            now_utc,
            "SingleEvalArmed",
            "SingleEvalReturnsTouched",
            format!(
                "persisted returns_touched=true history_sha={}",
                hist_entry.entry_sha256
            ),
        );
        self.persist_state_atomic(now_utc, inspector)?;

        // STEP 3: Mint private-field capability token ONLY after both files are durably fsynced.
        Ok(ReturnsAccessToken {
            program_id: self.record.program_id.clone(),
            panel_id: self.record.panel_id.clone(),
            attempt_id: armed_attempt_id,
            returns_touched_utc: touched_utc,
            history_entry_sha256: hist_entry.entry_sha256,
        })
    }

    fn verify_returns_token(
        &self,
        token: &ReturnsAccessToken,
    ) -> Result<DateTime<Utc>, CustodianError> {
        self.ensure_not_forensic_hold()?;
        let (active_attempt_id, active_hist_sha, scope_max_str) = match &self.record.phase {
            CustodianPhase::SingleEvalReturnsTouched {
                attempt_id,
                returns_touched_history_sha256,
                scope_max_date_utc,
                ..
            } => (
                attempt_id.as_str(),
                returns_touched_history_sha256.as_str(),
                scope_max_date_utc.as_str(),
            ),
            other => {
                return Err(CustodianError::ReturnsAccessTokenMismatch {
                    detail: format!(
                        "forward returns require SingleEvalReturnsTouched phase, currently {}",
                        other.variant_name()
                    ),
                });
            }
        };
        if !self.record.returns_touched {
            return Err(CustodianError::ReturnsAccessTokenMismatch {
                detail: "custodian record does not have returns_touched=true".to_owned(),
            });
        }
        if token.program_id != self.record.program_id
            || token.panel_id != self.record.panel_id
            || token.attempt_id != active_attempt_id
            || token.history_entry_sha256 != active_hist_sha
        {
            return Err(CustodianError::ReturnsAccessTokenMismatch {
                detail: format!(
                    "token ({}, {}, {}) does not match active custodian ({}, {}, {})",
                    token.program_id,
                    token.panel_id,
                    token.attempt_id,
                    self.record.program_id,
                    self.record.panel_id,
                    active_attempt_id
                ),
            });
        }
        validate_utc_rfc3339_ceiling(
            scope_max_str,
            HARD_MAX_DATE_YYYYMMDD,
            "custodian.scope_max_date_utc",
        )
    }

    fn verify_observed_dates_within_declared_domain(
        &self,
        auditor: &mut ScopedPathAuditor,
        bounds: &ScannedFileDateBounds,
    ) -> Result<(), CustodianError> {
        let domain_start = self.record.data_domain.date_start_naive()?;
        let domain_end = self.record.data_domain.date_end_naive()?;
        if bounds.min_date < domain_start || bounds.max_date > domain_end {
            auditor.record_date_ceiling_breach();
            return Err(CustodianError::DateCeilingViolation {
                field: "custodian.data_domain.actual_vs_declared".to_owned(),
                detail: format!(
                    "observed file date range '{}..{}' escapes declared DataDomainKey '{}..{}'",
                    bounds.min_date, bounds.max_date, domain_start, domain_end
                ),
            });
        }
        Ok(())
    }

    /// Repair #2 + #4 + P1-4 gated forward-return file open: requires a valid matching
    /// `&ReturnsAccessToken`, opens the file strictly through `ScopedPathAuditor`, derives
    /// the true observed date bounds directly from the opened UTF-8/CSV/JSON file bytes, and
    /// verifies those observed dates lie strictly inside the declared `DataDomainKey` window.
    pub fn open_forward_returns(
        &self,
        token: &ReturnsAccessToken,
        auditor: &mut ScopedPathAuditor,
        path: &Path,
    ) -> Result<OpenedForwardReturns, CustodianError> {
        self.open_forward_returns_with_policy(token, auditor, path, &DateScanPolicy::StrictRawBytes)
    }

    /// Policy-aware gated forward-return open supporting structured CSV observation columns
    /// with allowed `2026+` futures/options contract maturity columns.
    pub fn open_forward_returns_with_policy(
        &self,
        token: &ReturnsAccessToken,
        auditor: &mut ScopedPathAuditor,
        path: &Path,
        policy: &DateScanPolicy,
    ) -> Result<OpenedForwardReturns, CustodianError> {
        let scope_max = self.verify_returns_token(token)?;
        auditor.bind_or_verify_token_history_sha256(token.history_entry_sha256())?;
        let (bytes, bounds, file_sha256) =
            auditor.read_dated_bytes_with_policy(path, scope_max, policy)?;
        self.verify_observed_dates_within_declared_domain(auditor, &bounds)?;
        Ok(OpenedForwardReturns {
            bytes,
            min_date_observed: bounds.min_date,
            max_date_observed: bounds.max_date,
            max_date_observed_utc: bounds.max_timestamp_utc,
            date_token_count: bounds.date_token_count,
            file_sha256,
        })
    }

    /// Binary-format gated forward-return open (e.g., Databento `.dbn`/`.dbn.zst`, `.f32` panels)
    /// verifying caller-extracted record timestamps against `scope_max_date_utc`, `< 2026-01-01`,
    /// and the declared `DataDomainKey` date range without requiring UTF-8 byte decoding.
    pub fn open_forward_returns_binary<F>(
        &self,
        token: &ReturnsAccessToken,
        auditor: &mut ScopedPathAuditor,
        path: &Path,
        extractor: F,
    ) -> Result<OpenedForwardReturns, CustodianError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<DateTime<Utc>>, String>,
    {
        let scope_max = self.verify_returns_token(token)?;
        auditor.bind_or_verify_token_history_sha256(token.history_entry_sha256())?;
        let (bytes, bounds, file_sha256) =
            auditor.read_binary_dated_bytes(path, scope_max, extractor)?;
        self.verify_observed_dates_within_declared_domain(auditor, &bounds)?;
        Ok(OpenedForwardReturns {
            bytes,
            min_date_observed: bounds.min_date,
            max_date_observed: bounds.max_date,
            max_date_observed_utc: bounds.max_timestamp_utc,
            date_token_count: bounds.date_token_count,
            file_sha256,
        })
    }

    /// Repair #2 gated forward-return / rank-IC evaluation entrypoint: requires a valid matching
    /// `&ReturnsAccessToken` minted after durable `returns_touched = true` persistence.
    pub fn evaluate_with_returns<T, F>(
        &self,
        token: &ReturnsAccessToken,
        evaluator: F,
    ) -> Result<T, CustodianError>
    where
        F: FnOnce(&ReturnsAccessToken) -> Result<T, CustodianError>,
    {
        let _ = self.verify_returns_token(token)?;
        evaluator(token)
    }

    /// Repair #1 + #4 + #5 — Settle evaluation separating cryptographic/system integrity from
    /// economic kill switches.
    ///
    /// - Consumes `ReturnsAccessToken` and verifies non-forgeable `MeasuredRuntimeProof`.
    /// - ANY runtime integrity violation (`nav_conservation`, `admm_residual`, `date_ceiling`,
    ///   `sealed_or_holdout_paths_touched != 0`, `active_child_processes != 0`,
    ///   `i128_overflow_count != 0`, invalid `report_artifact_sha256`, or non-finite numbers)
    ///   transitions to `AbortedForensicHold` and writes Repair #5 `incident_<id>_manifest.json`.
    /// - When integrity is 100% clean, evaluates `EconomicKillSwitches` and settles cleanly to
    ///   `CustodianPhase::Settled { verdict: Pass | Fail, retired, failed_economic_gates,
    ///   next_stage_authorized, .. }` persisted to BOTH `custodian_state.json` and
    ///   `attempt_history.jsonl` — NEVER entering `AbortedForensicHold` on economic failure!
    pub fn settle_evaluation(
        &mut self,
        token: ReturnsAccessToken,
        proof: &MeasuredRuntimeProof,
        economics: &EconomicKillSwitches,
        thresholds: &EconomicThresholds,
        req: &SettleRequest,
        inspector: &dyn ProcessInspector,
    ) -> Result<SettledReceipt, CustodianError> {
        self.ensure_not_forensic_hold()?;
        if let CustodianPhase::Settled { attempt_id, .. } = &self.record.phase {
            return Err(CustodianError::StateTransitionDenied {
                from_state: "Settled".to_owned(),
                action: "settle_evaluation".to_owned(),
                reason: format!("attempt '{attempt_id}' is already terminally settled"),
            });
        }
        guard_non_sealed_path(&req.receipt_out_path)?;
        check_no_bracketed_g6_token(&req.summary, "settle_request.summary")?;

        if let Err(err) = self.verify_returns_token(&token) {
            let reason = format!("invalid ReturnsAccessToken during settlement: {err}");
            let _ = self.abort_to_forensic_hold(reason, false, req.now_utc, inspector)?;
            return Err(err);
        }

        // P1-1: Cryptographically verify caller thresholds match sealed thresholds & thresholds_sha256!
        let computed_thresholds_sha = match thresholds.compute_sha256() {
            Ok(digest) => digest,
            Err(err) => {
                let detail = format!(
                    "caller supplied invalid or non-finite thresholds at settlement: {err}"
                );
                let archived =
                    self.abort_to_forensic_hold(detail, false, req.now_utc, inspector)?;
                return Err(CustodianError::ThresholdsMismatch {
                    incident_id: archived.manifest.incident_id,
                    expected_sha256: self.record.thresholds_sha256.clone(),
                    actual_sha256: "INVALID_THRESHOLDS".to_owned(),
                    manifest_path: archived.manifest_path,
                });
            }
        };
        if thresholds != &self.record.thresholds
            || computed_thresholds_sha != self.record.thresholds_sha256
        {
            let detail = format!(
                "settlement thresholds tampered or diverged from sealed thresholds (expected {}, actual {})",
                self.record.thresholds_sha256, computed_thresholds_sha
            );
            let archived = self.abort_to_forensic_hold(detail, false, req.now_utc, inspector)?;
            return Err(CustodianError::ThresholdsMismatch {
                incident_id: archived.manifest.incident_id,
                expected_sha256: self.record.thresholds_sha256.clone(),
                actual_sha256: computed_thresholds_sha,
                manifest_path: archived.manifest_path,
            });
        }

        if proof.program_id() != self.record.program_id
            || proof.panel_id() != self.record.panel_id
            || proof.attempt_id() != self.record.attempt_id
        {
            let reason = format!(
                "MeasuredRuntimeProof identity ({}, {}, {}) mismatches custodian ({}, {}, {})",
                proof.program_id(),
                proof.panel_id(),
                proof.attempt_id(),
                self.record.program_id,
                self.record.panel_id,
                self.record.attempt_id
            );
            let archived =
                self.abort_to_forensic_hold(reason.clone(), false, req.now_utc, inspector)?;
            return Err(CustodianError::RuntimeIntegrityBreach {
                incident_id: archived.manifest.incident_id,
                invariant: "PROOF_IDENTITY_MATCH".to_owned(),
                detail: reason,
                manifest_path: archived.manifest_path,
            });
        }

        // INTEGRITY CHECK FIRST (Repair #1 & #4): breaches enter AbortedForensicHold + Repair #5 archive.
        if let Err((invariant, detail)) = proof.check_all_clean() {
            let unresolved = proof.snapshot().active_child_processes > 0;
            let reason = format!("runtime integrity breach on {invariant}: {detail}");
            let archived =
                self.abort_to_forensic_hold(reason, unresolved, req.now_utc, inspector)?;
            return Err(CustodianError::RuntimeIntegrityBreach {
                incident_id: archived.manifest.incident_id,
                invariant: invariant.to_owned(),
                detail,
                manifest_path: archived.manifest_path,
            });
        }

        // P1-B: Verify the MeasuredRuntimeProof's ScopedPathAuditor is cryptographically bound
        // to THIS ReturnsAccessToken's history_entry_sha256 (blocking wrong-auditor substitution).
        if proof.bound_history_entry_sha256() != Some(token.history_entry_sha256()) {
            let detail = format!(
                "ScopedPathAuditor token binding {:?} does not match active ReturnsAccessToken history_entry_sha256 '{}'",
                proof.bound_history_entry_sha256(),
                token.history_entry_sha256()
            );
            let archived = self.abort_to_forensic_hold(
                format!("runtime integrity breach on AUDITOR_TOKEN_BINDING_MISMATCH: {detail}"),
                false,
                req.now_utc,
                inspector,
            )?;
            return Err(CustodianError::RuntimeIntegrityBreach {
                incident_id: archived.manifest.incident_id,
                invariant: "AUDITOR_TOKEN_BINDING_MISMATCH".to_owned(),
                detail,
                manifest_path: archived.manifest_path,
            });
        }

        // Bind proof scope_max_date_utc and max_date_observed_utc strictly to this custodian's sealed scope!
        let record_scope_max = validate_utc_rfc3339_ceiling(
            &self.record.scope_max_date_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "custodian.scope_max_date_utc",
        )?;
        let proof_scope_utc = validate_utc_rfc3339_ceiling(
            proof.snapshot().scope_max_date_utc(),
            HARD_MAX_DATE_YYYYMMDD,
            "proof.scope_max_date_utc",
        );
        let proof_obs_utc = validate_utc_rfc3339_ceiling(
            proof.snapshot().max_date_observed_utc(),
            HARD_MAX_DATE_YYYYMMDD,
            "proof.max_date_observed_utc",
        );
        let scope_bound_ok = match (proof_scope_utc, proof_obs_utc) {
            (Ok(p_scope), Ok(p_obs)) => {
                proof.snapshot().scope_max_date_utc() == self.record.scope_max_date_utc
                    && p_scope == record_scope_max
                    && p_obs <= record_scope_max
            }
            _ => false,
        };
        if !scope_bound_ok {
            let detail = format!(
                "MeasuredRuntimeProof date scope (scope_max='{}', max_observed='{}') violates custodian sealed scope_max_date_utc '{}'",
                proof.snapshot().scope_max_date_utc(),
                proof.snapshot().max_date_observed_utc(),
                self.record.scope_max_date_utc
            );
            let archived = self.abort_to_forensic_hold(
                format!("runtime integrity breach on PROOF_SCOPE_CEILING_MATCH: {detail}"),
                false,
                req.now_utc,
                inspector,
            )?;
            return Err(CustodianError::RuntimeIntegrityBreach {
                incident_id: archived.manifest.incident_id,
                invariant: "PROOF_SCOPE_CEILING_MATCH".to_owned(),
                detail,
                manifest_path: archived.manifest_path,
            });
        }

        // ECONOMIC EVALUATION SECOND (Repair #1): clean economic FAIL settles with retired=true, NEVER AbortedForensicHold!
        let outcome = match economics.evaluate(thresholds) {
            Ok(out) => out,
            Err(err @ CustodianError::NonFiniteValue { .. }) => {
                let detail = err.to_string();
                let archived = self.abort_to_forensic_hold(
                    format!("non-finite economic metric integrity breach: {detail}"),
                    false,
                    req.now_utc,
                    inspector,
                )?;
                return Err(CustodianError::RuntimeIntegrityBreach {
                    incident_id: archived.manifest.incident_id,
                    invariant: "FINITE_METRICS".to_owned(),
                    detail,
                    manifest_path: archived.manifest_path,
                });
            }
            Err(err) => return Err(err),
        };

        let cand_ids: Vec<String> = self
            .record
            .registered_candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect();
        let settled_utc = format_utc_rfc3339(req.now_utc);

        let mut receipt = SettledReceipt {
            schema_version: SETTLED_RECEIPT_SCHEMA_VERSION.to_owned(),
            program_id: self.record.program_id.clone(),
            panel_id: self.record.panel_id.clone(),
            data_domain: self.record.data_domain.clone(),
            attempt_id: self.record.attempt_id.clone(),
            prereg_sha256: self.record.prereg_sha256.clone(),
            thresholds_sha256: self.record.thresholds_sha256.clone(),
            candidate_ids: cand_ids.clone(),
            verdict: outcome.verdict,
            retired: outcome.retired,
            next_stage_authorized: outcome.next_stage_authorized,
            failed_economic_gates: outcome.failed_economic_gates.clone(),
            runtime_integrity: proof.snapshot().clone(),
            runtime_proof_sha256: proof.proof_sha256().to_owned(),
            economic_kill_switches: economics.clone(),
            economic_thresholds: self.record.thresholds.clone(),
            summary: req.summary.clone(),
            settled_utc: settled_utc.clone(),
            receipt_sha256: String::new(),
        };
        receipt.receipt_sha256 = receipt.compute_receipt_sha256()?;
        let _ = atomic_write_json(&req.receipt_out_path, &receipt)?;

        let hist_entry = self.history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: req.now_utc,
                program_id: self.record.program_id.clone(),
                panel_id: self.record.panel_id.clone(),
                data_domain: self.record.data_domain.clone(),
                attempt_id: self.record.attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::Settled,
                returns_touched: true,
                retired: outcome.retired,
                prereg_sha256: Some(self.record.prereg_sha256.clone()),
                thresholds: Some(self.record.thresholds.clone()),
                thresholds_sha256: Some(self.record.thresholds_sha256.clone()),
                candidate_ids: cand_ids,
                verdict: Some(outcome.verdict),
                failed_economic_gates: outcome.failed_economic_gates.clone(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: format!(
                    "settled verdict={:?} retired={} next_stage_authorized={} receipt={}",
                    outcome.verdict,
                    outcome.retired,
                    outcome.next_stage_authorized,
                    receipt.receipt_sha256
                ),
            },
            &self.config.owner,
            inspector,
        )?;

        self.record.attempt_history_len = hist_entry.seq;
        self.record.attempt_history_head_sha256 = hist_entry.entry_sha256;
        self.record.retired = outcome.retired;
        self.record.next_stage_authorized = outcome.next_stage_authorized;
        self.record.phase = CustodianPhase::Settled {
            attempt_id: self.record.attempt_id.clone(),
            verdict: outcome.verdict,
            retired: outcome.retired,
            failed_economic_gates: outcome.failed_economic_gates,
            next_stage_authorized: outcome.next_stage_authorized,
            receipt_sha256: receipt.receipt_sha256.clone(),
            settled_utc,
        };
        self.push_audit_event(
            req.now_utc,
            "SingleEvalReturnsTouched",
            "Settled",
            format!(
                "settled {:?} retired={} next_stage_authorized={}",
                outcome.verdict, outcome.retired, outcome.next_stage_authorized
            ),
        );
        self.persist_state_atomic(req.now_utc, inspector)?;
        Ok(receipt)
    }

    /// Reconcile an interrupted `SingleEvalArmed` or `SingleEvalReturnsTouched` run after crash/OOM
    /// into terminal `AbortedForensicHold` with Repair #5 incident archival (zero slot refund).
    pub fn reconcile_interrupted_run(
        &mut self,
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
    ) -> Result<IncidentManifest, CustodianError> {
        self.ensure_not_forensic_hold()?;
        match &self.record.phase {
            CustodianPhase::SingleEvalArmed { attempt_id, .. }
            | CustodianPhase::SingleEvalReturnsTouched { attempt_id, .. } => {
                let reason = format!(
                    "interrupted evaluation '{}' reconciled from phase {} (returns_touched={}, zero refund)",
                    attempt_id,
                    self.record.phase.variant_name(),
                    self.record.returns_touched
                );
                let archived = self.abort_to_forensic_hold(reason, false, now_utc, inspector)?;
                Ok(archived.manifest)
            }
            other => Err(CustodianError::StateTransitionDenied {
                from_state: other.variant_name().to_owned(),
                action: "reconcile_interrupted_run".to_owned(),
                reason:
                    "no interrupted SingleEvalArmed or SingleEvalReturnsTouched run to reconcile"
                        .to_owned(),
            }),
        }
    }

    /// Transition to terminal absorbing `AbortedForensicHold` and write Repair #5 incident manifest.
    pub fn abort_to_forensic_hold(
        &mut self,
        reason: String,
        orphan_processes_unresolved: bool,
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
    ) -> Result<crate::incident::ArchivedIncident, CustodianError> {
        if let CustodianPhase::Settled {
            attempt_id,
            verdict,
            ..
        } = &self.record.phase
        {
            return Err(CustodianError::StateTransitionDenied {
                from_state: "Settled".to_owned(),
                action: "abort_to_forensic_hold".to_owned(),
                reason: format!(
                    "cannot overwrite terminal Settled phase (attempt '{attempt_id}', verdict {verdict:?}) with AbortedForensicHold"
                ),
            });
        }
        if let CustodianPhase::AbortedForensicHold {
            incident_id,
            incident_manifest_path,
            incident_manifest_sha256,
            ..
        } = &self.record.phase
        {
            let manifest_path = PathBuf::from(incident_manifest_path);
            guard_non_sealed_path(&manifest_path)?;
            let canon_dir =
                fs::canonicalize(&self.config.incident_dir).map_err(|e| CustodianError::Io {
                    path: self.config.incident_dir.display().to_string(),
                    message: format!("canonicalize incident_dir during replay verification: {e}"),
                })?;
            let canon_manifest =
                fs::canonicalize(&manifest_path).map_err(|e| CustodianError::Io {
                    path: manifest_path.display().to_string(),
                    message: format!(
                        "canonicalize incident manifest during replay verification: {e}"
                    ),
                })?;
            let dir_prefix = normalize_dir_prefix(&canon_dir);
            let man_norm = normalize_file_path(&canon_manifest);
            if !man_norm.starts_with(&dir_prefix) {
                return Err(CustodianError::ContractValidation {
                    field: "abort_to_forensic_hold.incident_manifest_path".to_owned(),
                    detail: format!(
                        "incident manifest '{}' lies outside configured incident_dir '{}'",
                        canon_manifest.display(),
                        canon_dir.display()
                    ),
                });
            }
            let raw = fs::read_to_string(&canon_manifest).map_err(|e| CustodianError::Io {
                path: canon_manifest.display().to_string(),
                message: e.to_string(),
            })?;
            let manifest: IncidentManifest =
                serde_json::from_str(&raw).map_err(|e| CustodianError::Json(e.to_string()))?;
            manifest.verify_integrity()?;
            if manifest.manifest_sha256 != *incident_manifest_sha256 {
                return Err(CustodianError::HashMismatch {
                    artifact: canon_manifest.display().to_string(),
                    expected: incident_manifest_sha256.clone(),
                    actual: manifest.manifest_sha256,
                });
            }
            if manifest.incident_id != *incident_id
                || manifest.incident_kind != IncidentKind::AbortedForensicHold
                || manifest.program_id != self.record.program_id
                || manifest.panel_id != self.record.panel_id
                || manifest.attempt_id != self.record.attempt_id
            {
                return Err(CustodianError::ContractValidation {
                    field: "abort_to_forensic_hold.manifest_binding".to_owned(),
                    detail: format!(
                        "on-disk incident manifest ({}, {:?}, {}, {}, {}) does not match custodian hold ({}, AbortedForensicHold, {}, {}, {})",
                        manifest.incident_id,
                        manifest.incident_kind,
                        manifest.program_id,
                        manifest.panel_id,
                        manifest.attempt_id,
                        incident_id,
                        self.record.program_id,
                        self.record.panel_id,
                        self.record.attempt_id
                    ),
                });
            }
            return Ok(crate::incident::ArchivedIncident {
                manifest_path,
                manifest,
            });
        }

        let from_phase = self.record.phase.variant_name().to_owned();
        let aborted_utc = format_utc_rfc3339(now_utc);
        let seed = format!(
            "FH|{}|{}|{}|{}|{}|{reason}",
            self.record.program_id,
            self.record.panel_id,
            self.record.attempt_id,
            self.record.fence_epoch,
            aborted_utc
        );
        let incident_id = format!("FH-{}", &sha256_hex(seed.as_bytes())[..16]);

        let state_path = self.config.custodian_state_path();
        let trials_path = self.config.trials_ledger_path();
        let archived = write_incident_manifest(&IncidentArchiveInput {
            incident_id: &incident_id,
            incident_kind: IncidentKind::AbortedForensicHold,
            created_utc: now_utc,
            program_id: &self.record.program_id,
            panel_id: &self.record.panel_id,
            attempt_id: &self.record.attempt_id,
            reason: &reason,
            workspace_root: &self.config.workspace_root,
            incident_dir: &self.config.incident_dir,
            custodian_state_path: &state_path,
            trials_ledger_path: &trials_path,
            attempt_history_path: self.history.path(),
        })?;

        let cand_ids: Vec<String> = self
            .record
            .registered_candidates
            .iter()
            .map(|c| c.candidate_id.clone())
            .collect();
        let hist_entry = self.history.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: now_utc,
                program_id: self.record.program_id.clone(),
                panel_id: self.record.panel_id.clone(),
                data_domain: self.record.data_domain.clone(),
                attempt_id: self.record.attempt_id.clone(),
                event_kind: AttemptHistoryEventKind::AbortedForensicHold,
                returns_touched: self.record.returns_touched,
                retired: self.record.retired,
                prereg_sha256: Some(self.record.prereg_sha256.clone()),
                thresholds: Some(self.record.thresholds.clone()),
                thresholds_sha256: Some(self.record.thresholds_sha256.clone()),
                candidate_ids: cand_ids,
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: Some(incident_id.clone()),
                incident_manifest_sha256: Some(archived.manifest.manifest_sha256.clone()),
                detail: format!("terminal forensic hold {incident_id}: {reason}"),
            },
            &self.config.owner,
            inspector,
        )?;

        self.record.attempt_history_len = hist_entry.seq;
        self.record.attempt_history_head_sha256 = hist_entry.entry_sha256;
        self.record.next_stage_authorized = false;
        self.record.phase = CustodianPhase::AbortedForensicHold {
            incident_id: incident_id.clone(),
            reason: reason.clone(),
            aborted_utc,
            incident_manifest_path: archived.manifest_path.display().to_string(),
            incident_manifest_sha256: archived.manifest.manifest_sha256.clone(),
            orphan_processes_unresolved,
        };
        self.push_audit_event(
            now_utc,
            &from_phase,
            "AbortedForensicHold",
            format!(
                "entered terminal forensic hold {incident_id} manifest_sha={}",
                archived.manifest.manifest_sha256
            ),
        );
        self.persist_state_atomic(now_utc, inspector)?;
        Ok(archived)
    }
}
