use crate::canonical::{
    CustodianLockGuard, HARD_MAX_DATE_YYYYMMDD, ProcessIdentity, ProcessInspector,
    atomic_write_json, canonical_sha256, check_no_bracketed_g6_token, format_utc_rfc3339,
    guard_non_sealed_path, to_canonical_json_bytes, validate_date_ceiling, validate_sha256_hex,
};
use crate::custodian::EconomicThresholds;
use crate::error::CustodianError;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default production path for the program-wide cross-reseal immutable attempt history ledger.
/// Always injectable via `CustodianConfig` for isolated deterministic tests.
pub const DEFAULT_ATTEMPT_HISTORY_PATH: &str = r"C:\dev\thermo-core-ledger\attempt_history.jsonl";

/// Genesis previous-entry digest for the first line of hash-chained JSONL ledgers.
pub const GENESIS_PREV_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Frozen v6 `P0-8` permanent closure receipt filename and SHA-256 digest.
pub const V6_P0_8_CLOSURE_RECEIPT_FILE: &str = "WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json";
pub const V6_P0_8_CLOSURE_RECEIPT_SHA256: &str =
    "ca49dd358ae9867a5201f2fcec7dba8311c309c69c8c1ee3c95e6876bd6f5b20";

const ATTEMPT_HISTORY_SCHEMA_VERSION: &str = "thermo-world.v7.attempt-history-entry.v1";
const ATTEMPT_HISTORY_ANCHOR_SCHEMA_VERSION: &str = "thermo-world.v7.attempt-history-anchor.v1";
const TRIALS_V7_SCHEMA_VERSION: &str = "thermo-world.v7.trial-candidate-intent.v1";

/// Canonical data-domain identity used to enforce unbypassable cross-program/cross-panel
/// retirement and post-return re-seal blocking (`P1-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataDomainKey {
    pub dataset_id: String,
    pub asset_class: String,
    pub date_start: String,
    pub date_end: String,
}

/// Fold domain identifiers by lowercasing ASCII, mapping `-`, `.`, ` `, `/`, `:`, `\`, `\t`
/// to `_`, collapsing consecutive `_`, and trimming leading/trailing `_`.
pub fn fold_domain_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = true;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        let is_sep = matches!(lower, '-' | '.' | ' ' | '/' | ':' | '\\' | '\t' | '_');
        if is_sep {
            if !prev_underscore {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(lower);
            prev_underscore = false;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

impl DataDomainKey {
    /// Construct and validate a canonical (trimmed, lowercase) `DataDomainKey`.
    pub fn new(
        dataset_id: impl Into<String>,
        asset_class: impl Into<String>,
        date_start: impl Into<String>,
        date_end: impl Into<String>,
    ) -> Result<Self, CustodianError> {
        let raw = Self {
            dataset_id: dataset_id.into(),
            asset_class: asset_class.into(),
            date_start: date_start.into(),
            date_end: date_end.into(),
        };
        raw.canonicalized()
    }

    /// Sentinel canonical domain used only when `PreregCustodian::open()` fails preflight memory
    /// check before a readable `custodian_state.json` exists.
    pub(crate) fn open_preflight_unknown() -> Self {
        Self {
            dataset_id: "custodian.open_preflight".to_owned(),
            asset_class: "open_preflight_unknown".to_owned(),
            date_start: "2010-01-01".to_owned(),
            date_end: "2010-01-01".to_owned(),
        }
    }

    /// Normalize (`trim` + ASCII lowercase for IDs) and strictly validate ISO `YYYY-MM-DD`
    /// bounds (`date_start <= date_end <= 2025-12-31`, `G6_APPROVED = FALSE`).
    pub fn canonicalized(&self) -> Result<Self, CustodianError> {
        let dataset_id = self.dataset_id.trim().to_ascii_lowercase();
        if dataset_id.is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "data_domain.dataset_id".to_owned(),
                detail: "dataset_id must be non-empty".to_owned(),
            });
        }
        check_no_bracketed_g6_token(&dataset_id, "data_domain.dataset_id")?;

        let asset_class = self.asset_class.trim().to_ascii_lowercase();
        if asset_class.is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "data_domain.asset_class".to_owned(),
                detail: "asset_class must be non-empty".to_owned(),
            });
        }
        check_no_bracketed_g6_token(&asset_class, "data_domain.asset_class")?;

        let date_start_trimmed = self.date_start.trim();
        let date_end_trimmed = self.date_end.trim();
        let start = validate_date_ceiling(
            date_start_trimmed,
            HARD_MAX_DATE_YYYYMMDD,
            "data_domain.date_start",
        )?;
        let end = validate_date_ceiling(
            date_end_trimmed,
            HARD_MAX_DATE_YYYYMMDD,
            "data_domain.date_end",
        )?;
        let canon_start = start.format("%Y-%m-%d").to_string();
        let canon_end = end.format("%Y-%m-%d").to_string();
        if date_start_trimmed != canon_start {
            return Err(CustodianError::ContractValidation {
                field: "data_domain.date_start".to_owned(),
                detail: format!(
                    "date_start '{date_start_trimmed}' must be strict canonical YYYY-MM-DD '{canon_start}'"
                ),
            });
        }
        if date_end_trimmed != canon_end {
            return Err(CustodianError::ContractValidation {
                field: "data_domain.date_end".to_owned(),
                detail: format!(
                    "date_end '{date_end_trimmed}' must be strict canonical YYYY-MM-DD '{canon_end}'"
                ),
            });
        }
        if start > end {
            return Err(CustodianError::ContractValidation {
                field: "data_domain.date_range".to_owned(),
                detail: format!("date_start '{canon_start}' exceeds date_end '{canon_end}'"),
            });
        }

        Ok(Self {
            dataset_id,
            asset_class,
            date_start: canon_start,
            date_end: canon_end,
        })
    }

    /// Verify that this `DataDomainKey` is already in strict canonical form.
    pub fn validate_canonical(&self) -> Result<(), CustodianError> {
        let canon = self.canonicalized()?;
        if *self != canon {
            return Err(CustodianError::ContractValidation {
                field: "data_domain".to_owned(),
                detail: format!(
                    "data_domain '{}' is not in canonical trimmed lowercase form '{}'",
                    self.summary_label(),
                    canon.summary_label()
                ),
            });
        }
        Ok(())
    }

    pub fn date_start_naive(&self) -> Result<NaiveDate, CustodianError> {
        validate_date_ceiling(
            self.date_start.trim(),
            HARD_MAX_DATE_YYYYMMDD,
            "data_domain.date_start",
        )
    }

    pub fn date_end_naive(&self) -> Result<NaiveDate, CustodianError> {
        validate_date_ceiling(
            self.date_end.trim(),
            HARD_MAX_DATE_YYYYMMDD,
            "data_domain.date_end",
        )
    }

    /// Returns `true` if `self` and `other` share the same separator-folded `dataset_id` OR the
    /// same separator-folded `asset_class` AND their date ranges overlap
    /// (`a.start <= b.end && b.start <= a.end`).
    pub fn overlaps_domain(&self, other: &Self) -> Result<bool, CustodianError> {
        let a = self.canonicalized()?;
        let b = other.canonicalized()?;
        let same_ds =
            fold_domain_identifier(&a.dataset_id) == fold_domain_identifier(&b.dataset_id);
        let same_ac =
            fold_domain_identifier(&a.asset_class) == fold_domain_identifier(&b.asset_class);
        if !same_ds && !same_ac {
            return Ok(false);
        }
        Ok(a.date_start <= b.date_end && b.date_start <= a.date_end)
    }

    pub fn summary_label(&self) -> String {
        format!(
            "dataset={} asset_class={} [{}..={}]",
            self.dataset_id, self.asset_class, self.date_start, self.date_end
        )
    }
}

/// Immutable compiled-in permanent retirement entry (`P1-3` / v6 `P0-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinPermanentRetirement {
    pub rule_id: &'static str,
    pub dataset_id: &'static str,
    pub asset_class: &'static str,
    pub date_start: &'static str,
    pub date_end: &'static str,
    pub receipt_file: &'static str,
    pub receipt_sha256: &'static str,
    pub reason: &'static str,
}

/// Compiled-in v6 `P0-8` permanent retirements enforced EVEN IF `attempt_history.jsonl` is
/// brand-new/empty and regardless of renamed `program_id` or `panel_id`.
pub const BUILTIN_PERMANENT_RETIREMENTS: &[BuiltinPermanentRetirement] = &[
    BuiltinPermanentRetirement {
        rule_id: "V6_P0_8_OPRA_US_EQUITY_OPTIONS",
        dataset_id: "opra.pillar",
        asset_class: "us_equity_options",
        date_start: "2015-01-01",
        date_end: "2025-12-31",
        receipt_file: V6_P0_8_CLOSURE_RECEIPT_FILE,
        receipt_sha256: V6_P0_8_CLOSURE_RECEIPT_SHA256,
        reason: "v6 P0-8 permanent retirement of US equities/options/SPX-SPY-VIX/dispersion (WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json)",
    },
    BuiltinPermanentRetirement {
        rule_id: "V6_P0_8_XNAS_US_EQUITIES",
        dataset_id: "xnas.itch",
        asset_class: "us_equities",
        date_start: "2015-01-01",
        date_end: "2025-12-31",
        receipt_file: V6_P0_8_CLOSURE_RECEIPT_FILE,
        receipt_sha256: V6_P0_8_CLOSURE_RECEIPT_SHA256,
        reason: "v6 P0-8 permanent retirement of US equities/options/SPX-SPY-VIX/dispersion (WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json)",
    },
    BuiltinPermanentRetirement {
        rule_id: "V6_P0_8_EQUS_SPX_SPY_VIX",
        dataset_id: "equs.mini",
        asset_class: "spx_spy_vix",
        date_start: "2015-01-01",
        date_end: "2025-12-31",
        receipt_file: V6_P0_8_CLOSURE_RECEIPT_FILE,
        receipt_sha256: V6_P0_8_CLOSURE_RECEIPT_SHA256,
        reason: "v6 P0-8 permanent retirement of US equities/options/SPX-SPY-VIX/dispersion (WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json)",
    },
    BuiltinPermanentRetirement {
        rule_id: "V6_P0_8_OPRA_SINGLE_NAME_DISPERSION",
        dataset_id: "opra.pillar",
        asset_class: "single_name_dispersion",
        date_start: "2015-01-01",
        date_end: "2025-12-31",
        receipt_file: V6_P0_8_CLOSURE_RECEIPT_FILE,
        receipt_sha256: V6_P0_8_CLOSURE_RECEIPT_SHA256,
        reason: "v6 P0-8 permanent retirement of US equities/options/SPX-SPY-VIX/dispersion (WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json)",
    },
];

const P0_8_DATE_START: &str = "2015-01-01";
const P0_8_DATE_END: &str = "2025-12-31";

/// Substring family stems banned under v6 `P0-8` after separator-folding (`-`, `.`, ` `, `/`, `:` -> `_`).
const P0_8_FAMILY_SUBSTRINGS: &[&str] = &[
    "opra",
    "xnas",
    "equs",
    "us_equit",
    "usequit",
    "us_stock",
    "usstock",
    "us_option",
    "usoption",
    "dispersion",
    "spx",
    "vix",
    "qqq",
    "iwm",
];

/// Exact `_`-delimited ticker tokens banned under v6 `P0-8` (token-bounded so legitimate terms
/// such as `rates` or `futures` never false-match `es`).
const P0_8_EXACT_TOKENS: &[&str] = &[
    "opra",
    "xnas",
    "equs",
    "spx",
    "spy",
    "vix",
    "dispersion",
    "qqq",
    "iwm",
    "es",
    "mes",
    "nq",
    "mnq",
    "rty",
];

fn match_p0_8_family_token(raw_identifier: &str) -> Option<&'static str> {
    let folded = fold_domain_identifier(raw_identifier);
    for &stem in P0_8_FAMILY_SUBSTRINGS {
        if folded.contains(stem) {
            return Some(stem);
        }
    }
    for tok in folded.split('_') {
        for &banned_tok in P0_8_EXACT_TOKENS {
            if tok == banned_tok {
                return Some(banned_tok);
            }
        }
    }
    None
}

/// Fail closed if `domain` overlaps any compiled-in v6 `P0-8` permanent retirement OR any
/// separator-folded v6 `P0-8` alias/family token (`opra`, `xnas`, `equs`, `us_equit`, `us_stock`,
/// `us_option`, `spx`, `spy`, `vix`, `dispersion`, `qqq`, `iwm`, `es`, `mes`, `nq`, `mnq`, `rty`)
/// overlapping `2015-01-01..=2025-12-31`.
pub fn check_builtin_permanent_retirements(domain: &DataDomainKey) -> Result<(), CustodianError> {
    let canonical = domain.canonicalized()?;
    for rule in BUILTIN_PERMANENT_RETIREMENTS {
        let rule_domain = DataDomainKey {
            dataset_id: rule.dataset_id.to_owned(),
            asset_class: rule.asset_class.to_owned(),
            date_start: rule.date_start.to_owned(),
            date_end: rule.date_end.to_owned(),
        };
        if canonical.overlaps_domain(&rule_domain)? {
            return Err(CustodianError::DomainRetiredResealForbidden {
                requested_domain: canonical.summary_label(),
                blocked_by: format!(
                    "{} ({} sha256={})",
                    rule.rule_id, rule.receipt_file, rule.receipt_sha256
                ),
                reason: rule.reason.to_owned(),
            });
        }
    }

    let overlaps_p0_8_window = canonical.date_start.as_str() <= P0_8_DATE_END
        && P0_8_DATE_START <= canonical.date_end.as_str();
    if overlaps_p0_8_window {
        if let Some(matched) = match_p0_8_family_token(&canonical.dataset_id) {
            return Err(CustodianError::DomainRetiredResealForbidden {
                requested_domain: canonical.summary_label(),
                blocked_by: format!(
                    "V6_P0_8_FAMILY_ALIAS[{matched}] ({V6_P0_8_CLOSURE_RECEIPT_FILE} sha256={V6_P0_8_CLOSURE_RECEIPT_SHA256})"
                ),
                reason: format!(
                    "dataset_id '{}' matches permanently retired v6 P0-8 family '{matched}' overlapping {P0_8_DATE_START}..={P0_8_DATE_END}",
                    canonical.dataset_id
                ),
            });
        }
        if let Some(matched) = match_p0_8_family_token(&canonical.asset_class) {
            return Err(CustodianError::DomainRetiredResealForbidden {
                requested_domain: canonical.summary_label(),
                blocked_by: format!(
                    "V6_P0_8_FAMILY_ALIAS[{matched}] ({V6_P0_8_CLOSURE_RECEIPT_FILE} sha256={V6_P0_8_CLOSURE_RECEIPT_SHA256})"
                ),
                reason: format!(
                    "asset_class '{}' matches permanently retired v6 P0-8 family '{matched}' overlapping {P0_8_DATE_START}..={P0_8_DATE_END}",
                    canonical.asset_class
                ),
            });
        }
    }
    Ok(())
}

/// Companion self-digested anchor file (`attempt_history.anchor.json`) pinning exact ledger
/// length and head SHA-256 so deleting, replacing, or truncating `attempt_history.jsonl`
/// always fails closed (`P1-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptHistoryAnchor {
    pub schema_version: String,
    pub entry_count: u64,
    pub head_sha256: String,
    pub updated_utc: String,
    pub anchor_sha256: String,
}

impl AttemptHistoryAnchor {
    pub fn compute_anchor_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.anchor_sha256 = String::new();
        canonical_sha256(&clone)
    }

    pub fn verify_integrity(&self, anchor_path: &Path) -> Result<(), CustodianError> {
        if self.schema_version != ATTEMPT_HISTORY_ANCHOR_SCHEMA_VERSION {
            return Err(CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: format!("unexpected anchor schema_version '{}'", self.schema_version),
            });
        }
        validate_sha256_hex(&self.head_sha256, "attempt_history_anchor.head_sha256").map_err(
            |_| CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: format!("invalid anchor head_sha256 '{}'", self.head_sha256),
            },
        )?;
        validate_sha256_hex(&self.anchor_sha256, "attempt_history_anchor.anchor_sha256").map_err(
            |_| CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: format!("invalid anchor_sha256 '{}'", self.anchor_sha256),
            },
        )?;
        if self.entry_count == 0 && self.head_sha256 != GENESIS_PREV_SHA256 {
            return Err(CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: format!(
                    "zero-entry anchor must pin GENESIS_PREV_SHA256, got '{}'",
                    self.head_sha256
                ),
            });
        }
        if self.entry_count > 0 && self.head_sha256 == GENESIS_PREV_SHA256 {
            return Err(CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: "non-empty anchor cannot pin GENESIS_PREV_SHA256".to_owned(),
            });
        }
        let actual = self.compute_anchor_sha256()?;
        if actual != self.anchor_sha256 {
            return Err(CustodianError::AttemptHistoryTampered {
                path: anchor_path.display().to_string(),
                line: 0,
                detail: format!(
                    "anchor digest mismatch: recorded {}, recomputed {actual}",
                    self.anchor_sha256
                ),
            });
        }
        Ok(())
    }
}

/// Compute companion anchor file path (`attempt_history.anchor.json`) beside `history_path`.
pub fn attempt_history_anchor_path(history_path: &Path) -> PathBuf {
    let file_name = history_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attempt_history.jsonl");
    let anchor_name = if let Some(stem) = file_name.strip_suffix(".jsonl") {
        format!("{stem}.anchor.json")
    } else {
        format!("{file_name}.anchor.json")
    };
    history_path.with_file_name(anchor_name)
}

/// Scientific/economic verdict for a cleanly integrity-verified evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EconomicVerdict {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "FAIL")]
    Fail,
}

/// Lifecycle event categories persisted across re-seals in `attempt_history.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptHistoryEventKind {
    Seal,
    CandidatesRegistered,
    ArmEvaluation,
    ReturnsTouched,
    PreCustodianAbort,
    AbortedForensicHold,
    Settled,
}

/// Single hash-chained line in `attempt_history.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptHistoryEntry {
    pub schema_version: String,
    pub seq: u64,
    pub timestamp_utc: String,
    pub program_id: String,
    pub panel_id: String,
    pub data_domain: DataDomainKey,
    pub attempt_id: String,
    pub event_kind: AttemptHistoryEventKind,
    pub returns_touched: bool,
    pub retired: bool,
    pub prereg_sha256: Option<String>,
    pub thresholds: Option<EconomicThresholds>,
    pub thresholds_sha256: Option<String>,
    pub candidate_ids: Vec<String>,
    pub verdict: Option<EconomicVerdict>,
    pub failed_economic_gates: Vec<String>,
    pub incident_id: Option<String>,
    pub incident_manifest_sha256: Option<String>,
    pub detail: String,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
}

impl AttemptHistoryEntry {
    pub fn compute_entry_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.entry_sha256 = String::new();
        canonical_sha256(&clone)
    }
}

/// Parameters for appending a new event to `attempt_history.jsonl`.
#[derive(Debug, Clone)]
pub struct NewAttemptHistoryEvent {
    pub timestamp_utc: DateTime<Utc>,
    pub program_id: String,
    pub panel_id: String,
    pub data_domain: DataDomainKey,
    pub attempt_id: String,
    pub event_kind: AttemptHistoryEventKind,
    pub returns_touched: bool,
    pub retired: bool,
    pub prereg_sha256: Option<String>,
    pub thresholds: Option<EconomicThresholds>,
    pub thresholds_sha256: Option<String>,
    pub candidate_ids: Vec<String>,
    pub verdict: Option<EconomicVerdict>,
    pub failed_economic_gates: Vec<String>,
    pub incident_id: Option<String>,
    pub incident_manifest_sha256: Option<String>,
    pub detail: String,
}

/// Cross-reseal immutable hash-chained ledger (`Repair #3` + `P1-3` domain retirement & anchor).
#[derive(Debug, Clone)]
pub struct AttemptHistoryLedger {
    path: PathBuf,
    anchor_path: PathBuf,
    lock_timeout: Duration,
}

impl AttemptHistoryLedger {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, CustodianError> {
        let path = path.into();
        guard_non_sealed_path(&path)?;
        let anchor_path = attempt_history_anchor_path(&path);
        guard_non_sealed_path(&anchor_path)?;
        Ok(Self {
            path,
            anchor_path,
            lock_timeout: Duration::from_secs(5),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn anchor_path(&self) -> &Path {
        &self.anchor_path
    }

    /// Explicitly initialize an empty anchored ledger (`entry_count = 0`,
    /// `head_sha256 = GENESIS_PREV_SHA256`). Refuses to overwrite a non-empty ledger.
    pub fn initialize_empty(
        &self,
        now_utc: DateTime<Utc>,
        owner: &ProcessIdentity,
        inspector: &dyn ProcessInspector,
    ) -> Result<AttemptHistoryAnchor, CustodianError> {
        guard_non_sealed_path(&self.path)?;
        guard_non_sealed_path(&self.anchor_path)?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| CustodianError::Io {
                path: parent.display().to_string(),
                message: format!("create attempt history dir: {e}"),
            })?;
        }
        let _lock = CustodianLockGuard::acquire(
            &self.path,
            owner,
            now_utc,
            inspector,
            self.lock_timeout,
            60,
        )?;
        let existing = self.verify_and_read_all()?;
        if !existing.is_empty() {
            return Err(CustodianError::StateTransitionDenied {
                from_state: format!("NonEmptyLedger(len={})", existing.len()),
                action: "AttemptHistoryLedger::initialize_empty".to_owned(),
                reason: "refusing to re-initialize a non-empty attempt_history.jsonl".to_owned(),
            });
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| CustodianError::Io {
                path: self.path.display().to_string(),
                message: format!("initialize empty attempt_history.jsonl: {e}"),
            })?;
        file.sync_all().map_err(|e| CustodianError::Io {
            path: self.path.display().to_string(),
            message: format!("fsync empty attempt_history.jsonl: {e}"),
        })?;
        let mut anchor = AttemptHistoryAnchor {
            schema_version: ATTEMPT_HISTORY_ANCHOR_SCHEMA_VERSION.to_owned(),
            entry_count: 0,
            head_sha256: GENESIS_PREV_SHA256.to_owned(),
            updated_utc: format_utc_rfc3339(now_utc),
            anchor_sha256: String::new(),
        };
        anchor.anchor_sha256 = anchor.compute_anchor_sha256()?;
        let _ = atomic_write_json(&self.anchor_path, &anchor)?;
        Ok(anchor)
    }

    /// Read and verify the companion `attempt_history.anchor.json` if present on disk.
    pub fn read_verified_anchor(&self) -> Result<Option<AttemptHistoryAnchor>, CustodianError> {
        guard_non_sealed_path(&self.anchor_path)?;
        if !self.anchor_path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.anchor_path).map_err(|e| {
            CustodianError::AttemptHistoryTampered {
                path: self.anchor_path.display().to_string(),
                line: 0,
                detail: format!("failed to read attempt_history.anchor.json: {e}"),
            }
        })?;
        let anchor: AttemptHistoryAnchor =
            serde_json::from_str(&raw).map_err(|e| CustodianError::AttemptHistoryTampered {
                path: self.anchor_path.display().to_string(),
                line: 0,
                detail: format!("malformed attempt_history.anchor.json: {e}"),
            })?;
        anchor.verify_integrity(&self.anchor_path)?;
        Ok(Some(anchor))
    }

    /// Read and cryptographically verify the entire hash chain of `attempt_history.jsonl` AND
    /// its companion anchor `attempt_history.anchor.json` (`P1-3`).
    ///
    /// - If `attempt_history.anchor.json` exists with `entry_count > 0` and `attempt_history.jsonl`
    ///   is deleted, missing, truncated, or mismatches head/length -> FAIL CLOSED (`AttemptHistoryTampered`).
    /// - If `attempt_history.jsonl` exists with `>= 1` entry and `attempt_history.anchor.json` is
    ///   missing or tampered -> FAIL CLOSED (`AttemptHistoryTampered`).
    pub fn verify_and_read_all(&self) -> Result<Vec<AttemptHistoryEntry>, CustodianError> {
        guard_non_sealed_path(&self.path)?;
        guard_non_sealed_path(&self.anchor_path)?;

        let anchor_opt = self.read_verified_anchor()?;
        if !self.path.exists() {
            if let Some(anchor) = anchor_opt
                && anchor.entry_count > 0
            {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: 0,
                    detail: format!(
                        "attempt_history.jsonl is missing/deleted while anchor records entry_count={} head_sha256={}",
                        anchor.entry_count, anchor.head_sha256
                    ),
                });
            }
            return Ok(Vec::new());
        }

        let raw = fs::read_to_string(&self.path).map_err(|e| CustodianError::Io {
            path: self.path.display().to_string(),
            message: e.to_string(),
        })?;
        let mut entries = Vec::new();
        let mut expected_prev = GENESIS_PREV_SHA256.to_owned();
        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: "unexpected blank line inside hash-chained ledger".to_owned(),
                });
            }
            let entry: AttemptHistoryEntry =
                serde_json::from_str(line).map_err(|e| CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("malformed or truncated JSON line: {e}"),
                })?;
            if entry.schema_version != ATTEMPT_HISTORY_SCHEMA_VERSION {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("unexpected schema_version '{}'", entry.schema_version),
                });
            }
            let expected_seq =
                u64::try_from(line_no).map_err(|_| CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: "line sequence overflow".to_owned(),
                })?;
            if entry.seq != expected_seq {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("expected seq {expected_seq}, got {}", entry.seq),
                });
            }
            if entry.prev_entry_sha256 != expected_prev {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!(
                        "broken hash chain: expected prev {}, got {}",
                        expected_prev, entry.prev_entry_sha256
                    ),
                });
            }
            if let Err(e) = entry.data_domain.validate_canonical() {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("invalid or non-canonical data_domain: {e}"),
                });
            }
            match (&entry.thresholds, &entry.thresholds_sha256) {
                (Some(t), Some(h)) => {
                    validate_sha256_hex(h, "attempt_history.thresholds_sha256").map_err(|_| {
                        CustodianError::AttemptHistoryTampered {
                            path: self.path.display().to_string(),
                            line: line_no,
                            detail: format!("invalid thresholds_sha256 '{h}'"),
                        }
                    })?;
                    let computed =
                        t.compute_sha256()
                            .map_err(|e| CustodianError::AttemptHistoryTampered {
                                path: self.path.display().to_string(),
                                line: line_no,
                                detail: format!("invalid thresholds in ledger entry: {e}"),
                            })?;
                    if computed != *h {
                        return Err(CustodianError::AttemptHistoryTampered {
                            path: self.path.display().to_string(),
                            line: line_no,
                            detail: format!(
                                "thresholds_sha256 mismatch: recorded {h}, recomputed {computed}"
                            ),
                        });
                    }
                }
                (None, None) => {}
                _ => {
                    return Err(CustodianError::AttemptHistoryTampered {
                        path: self.path.display().to_string(),
                        line: line_no,
                        detail: "thresholds and thresholds_sha256 must either both be present or both absent".to_owned(),
                    });
                }
            }
            validate_sha256_hex(&entry.entry_sha256, "attempt_history.entry_sha256").map_err(
                |_| CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("invalid entry_sha256 '{}'", entry.entry_sha256),
                },
            )?;
            let actual = entry.compute_entry_sha256()?;
            if actual != entry.entry_sha256 {
                return Err(CustodianError::AttemptHistoryTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!(
                        "entry digest mismatch: recorded {}, recomputed {actual}",
                        entry.entry_sha256
                    ),
                });
            }
            expected_prev = entry.entry_sha256.clone();
            entries.push(entry);
        }

        let actual_len =
            u64::try_from(entries.len()).map_err(|_| CustodianError::AttemptHistoryTampered {
                path: self.path.display().to_string(),
                line: 0,
                detail: "ledger entry count overflow".to_owned(),
            })?;
        let actual_head = entries
            .last()
            .map_or(GENESIS_PREV_SHA256, |e| e.entry_sha256.as_str());

        match anchor_opt {
            Some(anchor) => {
                if anchor.entry_count != actual_len || anchor.head_sha256 != actual_head {
                    return Err(CustodianError::AttemptHistoryTampered {
                        path: self.path.display().to_string(),
                        line: entries.len(),
                        detail: format!(
                            "attempt_history.jsonl disagrees with anchor (ledger len={actual_len} head={actual_head}, anchor len={} head={})",
                            anchor.entry_count, anchor.head_sha256
                        ),
                    });
                }
            }
            None => {
                if !entries.is_empty() {
                    return Err(CustodianError::AttemptHistoryTampered {
                        path: self.anchor_path.display().to_string(),
                        line: 0,
                        detail: format!(
                            "attempt_history.anchor.json is missing while attempt_history.jsonl contains {} entries",
                            entries.len()
                        ),
                    });
                }
            }
        }

        Ok(entries)
    }

    /// Enforce Repair #3 + P1-3 cross-reseal invariants on BOTH `(program_id, panel_id)` AND
    /// canonical `DataDomainKey` (with date-range overlap on same `dataset_id` OR same
    /// `asset_class`), PLUS immutable compiled-in v6 `P0-8` permanent retirements.
    pub fn check_reseal_allowed(
        &self,
        program_id: &str,
        panel_id: &str,
        data_domain: &DataDomainKey,
        new_attempt_id: &str,
    ) -> Result<Vec<AttemptHistoryEntry>, CustodianError> {
        let canonical_domain = data_domain.canonicalized()?;
        let entries = self.verify_and_read_all()?;

        // P1-3: Compiled-in v6 P0-8 permanent retirements apply EVEN on a brand-new empty ledger
        // and regardless of renamed program_id or panel_id.
        check_builtin_permanent_retirements(&canonical_domain)?;
        ensure_no_prior_touch_or_retirement(
            &entries,
            program_id,
            panel_id,
            &canonical_domain,
            Some(new_attempt_id),
        )?;
        Ok(entries)
    }

    /// Verify chain + anchor integrity under exclusive OS lock, append a new hash-chained entry
    /// with `sync_all`, and atomically update `attempt_history.anchor.json` (`P1-3`).
    pub fn append_event(
        &self,
        event: NewAttemptHistoryEvent,
        owner: &ProcessIdentity,
        inspector: &dyn ProcessInspector,
    ) -> Result<AttemptHistoryEntry, CustodianError> {
        guard_non_sealed_path(&self.path)?;
        guard_non_sealed_path(&self.anchor_path)?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| CustodianError::Io {
                path: parent.display().to_string(),
                message: format!("create attempt history dir: {e}"),
            })?;
        }
        let canonical_domain = event.data_domain.canonicalized()?;
        if matches!(
            event.event_kind,
            AttemptHistoryEventKind::Seal | AttemptHistoryEventKind::ReturnsTouched
        ) {
            check_builtin_permanent_retirements(&canonical_domain)?;
        }
        let (validated_thresholds, validated_thresholds_sha) =
            match (event.thresholds, event.thresholds_sha256) {
                (Some(t), Some(h)) => {
                    validate_sha256_hex(&h, "attempt_history_event.thresholds_sha256")?;
                    let computed = t.compute_sha256()?;
                    if computed != h {
                        return Err(CustodianError::HashMismatch {
                            artifact: "attempt_history_event.thresholds_sha256".to_owned(),
                            expected: h,
                            actual: computed,
                        });
                    }
                    (Some(t), Some(h))
                }
                (Some(t), None) => {
                    let computed = t.compute_sha256()?;
                    (Some(t), Some(computed))
                }
                (None, None) => (None, None),
                (None, Some(_)) => {
                    return Err(CustodianError::ContractValidation {
                        field: "attempt_history_event.thresholds".to_owned(),
                        detail: "thresholds_sha256 supplied without thresholds".to_owned(),
                    });
                }
            };

        let _lock = CustodianLockGuard::acquire(
            &self.path,
            owner,
            event.timestamp_utc,
            inspector,
            self.lock_timeout,
            60,
        )?;
        let existing = self.verify_and_read_all()?;
        // P1-A + X-14 P2-2: Enforce one-shot returns-touch, cross-program domain-overlap exclusion,
        // and duplicate Seal TOCTOU prevention directly under the exclusive attempt_history OS lock.
        match event.event_kind {
            AttemptHistoryEventKind::ReturnsTouched => {
                ensure_no_prior_touch_or_retirement(
                    &existing,
                    &event.program_id,
                    &event.panel_id,
                    &canonical_domain,
                    None,
                )?;
            }
            AttemptHistoryEventKind::Seal => {
                ensure_no_prior_touch_or_retirement(
                    &existing,
                    &event.program_id,
                    &event.panel_id,
                    &canonical_domain,
                    Some(&event.attempt_id),
                )?;
            }
            _ => {}
        }
        let (next_seq, prev_sha) = match existing.last() {
            Some(last) => (last.seq.saturating_add(1), last.entry_sha256.clone()),
            None => (1, GENESIS_PREV_SHA256.to_owned()),
        };

        let ts_str = format_utc_rfc3339(event.timestamp_utc);
        let mut entry = AttemptHistoryEntry {
            schema_version: ATTEMPT_HISTORY_SCHEMA_VERSION.to_owned(),
            seq: next_seq,
            timestamp_utc: ts_str.clone(),
            program_id: event.program_id,
            panel_id: event.panel_id,
            data_domain: canonical_domain,
            attempt_id: event.attempt_id,
            event_kind: event.event_kind,
            returns_touched: event.returns_touched,
            retired: event.retired,
            prereg_sha256: event.prereg_sha256,
            thresholds: validated_thresholds,
            thresholds_sha256: validated_thresholds_sha,
            candidate_ids: event.candidate_ids,
            verdict: event.verdict,
            failed_economic_gates: event.failed_economic_gates,
            incident_id: event.incident_id,
            incident_manifest_sha256: event.incident_manifest_sha256,
            detail: event.detail,
            prev_entry_sha256: prev_sha,
            entry_sha256: String::new(),
        };
        entry.entry_sha256 = entry.compute_entry_sha256()?;

        let mut line_bytes = to_canonical_json_bytes(&entry)?;
        line_bytes.push(b'\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| CustodianError::Io {
                path: self.path.display().to_string(),
                message: format!("open attempt_history.jsonl for append: {e}"),
            })?;
        file.write_all(&line_bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| CustodianError::Io {
                path: self.path.display().to_string(),
                message: format!("append and fsync attempt_history.jsonl: {e}"),
            })?;

        let mut anchor = AttemptHistoryAnchor {
            schema_version: ATTEMPT_HISTORY_ANCHOR_SCHEMA_VERSION.to_owned(),
            entry_count: entry.seq,
            head_sha256: entry.entry_sha256.clone(),
            updated_utc: ts_str,
            anchor_sha256: String::new(),
        };
        anchor.anchor_sha256 = anchor.compute_anchor_sha256()?;
        let _ = atomic_write_json(&self.anchor_path, &anchor)?;
        Ok(entry)
    }
}

/// Candidate role within the pre-return batch (`Repair #6`: 1 Primary + at most 1 NestedChallenger).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateRole {
    Primary,
    NestedChallenger,
}

/// Shared invariant helper used by both `check_reseal_allowed` and locked `append_event`
/// (`P1-A`): rejects any panel that already has a `retired` or `returns_touched` ledger entry,
/// any overlapping `data_domain` across programs/panels that already touched returns or retired,
/// and (at seal time) duplicate `attempt_id`s.
fn ensure_no_prior_touch_or_retirement(
    entries: &[AttemptHistoryEntry],
    program_id: &str,
    panel_id: &str,
    canonical_domain: &DataDomainKey,
    check_duplicate_attempt_id: Option<&str>,
) -> Result<(), CustodianError> {
    let mut first_retired: Option<(&str, &str)> = None;
    let mut first_returns_touched: Option<(&str, &str)> = None;
    let mut first_domain_blocked: Option<(String, String)> = None;
    let mut duplicate_attempt = false;

    for entry in entries {
        let exact_panel = entry.program_id == program_id && entry.panel_id == panel_id;
        let entry_touched_returns =
            entry.returns_touched || entry.event_kind == AttemptHistoryEventKind::ReturnsTouched;

        if exact_panel {
            if entry.retired && first_retired.is_none() {
                first_retired = Some((entry.attempt_id.as_str(), entry.timestamp_utc.as_str()));
            }
            if entry_touched_returns && first_returns_touched.is_none() {
                first_returns_touched =
                    Some((entry.attempt_id.as_str(), entry.timestamp_utc.as_str()));
            }
            if let Some(new_attempt_id) = check_duplicate_attempt_id
                && entry.attempt_id == new_attempt_id
            {
                duplicate_attempt = true;
            }
        }

        if (entry.retired || entry_touched_returns)
            && first_domain_blocked.is_none()
            && canonical_domain.overlaps_domain(&entry.data_domain)?
        {
            let status_tag = if entry.retired {
                "retired"
            } else {
                "returns_touched"
            };
            first_domain_blocked = Some((
                format!(
                    "prior attempt '{}' ({}/{}) at {}",
                    entry.attempt_id, entry.program_id, entry.panel_id, entry.timestamp_utc
                ),
                format!(
                    "overlaps prior {status_tag} domain {}",
                    entry.data_domain.summary_label()
                ),
            ));
        }
    }

    if let Some((prior_attempt_id, settled_utc)) = first_retired {
        return Err(CustodianError::PanelRetiredResealForbidden {
            program_id: program_id.to_owned(),
            panel_id: panel_id.to_owned(),
            prior_attempt_id: prior_attempt_id.to_owned(),
            settled_utc: settled_utc.to_owned(),
        });
    }
    if let Some((prior_attempt_id, returns_touched_utc)) = first_returns_touched {
        return Err(CustodianError::PostReturnResealForbidden {
            program_id: program_id.to_owned(),
            panel_id: panel_id.to_owned(),
            prior_attempt_id: prior_attempt_id.to_owned(),
            returns_touched_utc: returns_touched_utc.to_owned(),
        });
    }
    if let Some((blocked_by, reason)) = first_domain_blocked {
        return Err(CustodianError::DomainRetiredResealForbidden {
            requested_domain: canonical_domain.summary_label(),
            blocked_by,
            reason,
        });
    }
    if duplicate_attempt && let Some(new_attempt_id) = check_duplicate_attempt_id {
        return Err(CustodianError::ContractValidation {
            field: "attempt_id".to_owned(),
            detail: format!(
                "attempt_id '{new_attempt_id}' was already used for ({program_id}, {panel_id})"
            ),
        });
    }
    Ok(())
}

/// Pre-return specification for a single candidate registered in `trials_v7.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateSpec {
    pub candidate_id: String,
    pub role: CandidateRole,
    pub spec_sha256: String,
    pub description: String,
}

/// Hash-chained candidate registration intent line persisted in `trials_v7.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialCandidateIntentEntry {
    pub schema_version: String,
    pub seq: u64,
    pub timestamp_utc: String,
    pub program_id: String,
    pub panel_id: String,
    pub attempt_id: String,
    pub prereg_sha256: String,
    pub batch_size: usize,
    pub candidate_id: String,
    pub role: CandidateRole,
    pub spec_sha256: String,
    pub description: String,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
}

impl TrialCandidateIntentEntry {
    pub fn compute_entry_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.entry_sha256 = String::new();
        canonical_sha256(&clone)
    }
}

/// Hash-chained append-only candidate intent ledger (`trials_v7.jsonl`, `Repair #6`).
#[derive(Debug, Clone)]
pub struct TrialsLedger {
    path: PathBuf,
    lock_timeout: Duration,
}

/// Request parameters for appending a validated pre-return candidate batch to `trials_v7.jsonl`.
pub struct AppendCandidateBatchRequest<'a> {
    pub program_id: &'a str,
    pub panel_id: &'a str,
    pub attempt_id: &'a str,
    pub prereg_sha256: &'a str,
    pub candidates: &'a [CandidateSpec],
    pub now_utc: DateTime<Utc>,
    pub owner: &'a ProcessIdentity,
}

impl TrialsLedger {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, CustodianError> {
        let path = path.into();
        guard_non_sealed_path(&path)?;
        Ok(Self {
            path,
            lock_timeout: Duration::from_secs(5),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn verify_and_read_all(&self) -> Result<Vec<TrialCandidateIntentEntry>, CustodianError> {
        guard_non_sealed_path(&self.path)?;
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path).map_err(|e| CustodianError::Io {
            path: self.path.display().to_string(),
            message: e.to_string(),
        })?;
        let mut entries = Vec::new();
        let mut expected_prev = GENESIS_PREV_SHA256.to_owned();
        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                return Err(CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: "unexpected blank line inside trials_v7.jsonl".to_owned(),
                });
            }
            let entry: TrialCandidateIntentEntry =
                serde_json::from_str(line).map_err(|e| CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("malformed JSON line: {e}"),
                })?;
            if entry.schema_version != TRIALS_V7_SCHEMA_VERSION {
                return Err(CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("unexpected schema_version '{}'", entry.schema_version),
                });
            }
            let expected_seq =
                u64::try_from(line_no).map_err(|_| CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: "line sequence overflow".to_owned(),
                })?;
            if entry.seq != expected_seq {
                return Err(CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!("expected seq {expected_seq}, got {}", entry.seq),
                });
            }
            if entry.prev_entry_sha256 != expected_prev {
                return Err(CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!(
                        "broken hash chain: expected prev {}, got {}",
                        expected_prev, entry.prev_entry_sha256
                    ),
                });
            }
            let actual = entry.compute_entry_sha256()?;
            if actual != entry.entry_sha256 {
                return Err(CustodianError::TrialsLedgerTampered {
                    path: self.path.display().to_string(),
                    line: line_no,
                    detail: format!(
                        "entry digest mismatch: recorded {}, recomputed {actual}",
                        entry.entry_sha256
                    ),
                });
            }
            expected_prev = entry.entry_sha256.clone();
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Append an entire validated pre-return candidate batch (1..=2 entries) atomically under lock.
    pub fn append_candidate_batch(
        &self,
        req: &AppendCandidateBatchRequest<'_>,
        inspector: &dyn ProcessInspector,
    ) -> Result<Vec<TrialCandidateIntentEntry>, CustodianError> {
        guard_non_sealed_path(&self.path)?;
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| CustodianError::Io {
                path: parent.display().to_string(),
                message: format!("create trials ledger dir: {e}"),
            })?;
        }
        let _lock = CustodianLockGuard::acquire(
            &self.path,
            req.owner,
            req.now_utc,
            inspector,
            self.lock_timeout,
            60,
        )?;
        let existing = self.verify_and_read_all()?;
        let mut next_seq = existing.last().map_or(1, |last| last.seq.saturating_add(1));
        let mut prev_sha = existing.last().map_or_else(
            || GENESIS_PREV_SHA256.to_owned(),
            |last| last.entry_sha256.clone(),
        );

        let ts_str = format_utc_rfc3339(req.now_utc);
        let mut appended = Vec::with_capacity(req.candidates.len());
        let mut payload = Vec::new();
        for cand in req.candidates {
            let mut entry = TrialCandidateIntentEntry {
                schema_version: TRIALS_V7_SCHEMA_VERSION.to_owned(),
                seq: next_seq,
                timestamp_utc: ts_str.clone(),
                program_id: req.program_id.to_owned(),
                panel_id: req.panel_id.to_owned(),
                attempt_id: req.attempt_id.to_owned(),
                prereg_sha256: req.prereg_sha256.to_owned(),
                batch_size: req.candidates.len(),
                candidate_id: cand.candidate_id.clone(),
                role: cand.role,
                spec_sha256: cand.spec_sha256.clone(),
                description: cand.description.clone(),
                prev_entry_sha256: prev_sha,
                entry_sha256: String::new(),
            };
            entry.entry_sha256 = entry.compute_entry_sha256()?;
            let line = to_canonical_json_bytes(&entry)?;
            payload.extend_from_slice(&line);
            payload.push(b'\n');
            prev_sha = entry.entry_sha256.clone();
            next_seq = next_seq.saturating_add(1);
            appended.push(entry);
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| CustodianError::Io {
                path: self.path.display().to_string(),
                message: format!("open trials_v7.jsonl for append: {e}"),
            })?;
        file.write_all(&payload)
            .and_then(|()| file.sync_all())
            .map_err(|e| CustodianError::Io {
                path: self.path.display().to_string(),
                message: format!("append and fsync trials_v7.jsonl: {e}"),
            })?;
        Ok(appended)
    }
}
