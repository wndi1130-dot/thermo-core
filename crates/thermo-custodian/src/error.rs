use std::path::PathBuf;
use thiserror::Error;

/// Fail-closed error taxonomy for the THERMO-WORLD v7 Rank 0 Preregistration Custodian.
#[derive(Debug, Error)]
pub enum CustodianError {
    #[error("I/O error on '{path}': {message}")]
    Io { path: String, message: String },

    #[error("JSON serialization/deserialization error: {0}")]
    Json(String),

    #[error("non-finite numeric value in '{field}': {detail}")]
    NonFiniteValue { field: String, detail: String },

    #[error("invalid 64-hex SHA-256 in '{field}': '{value}'")]
    InvalidSha256 { field: String, value: String },

    #[error("contract validation failed on '{field}': {detail}")]
    ContractValidation { field: String, detail: String },

    #[error("date ceiling violation on '{field}': {detail}")]
    DateCeilingViolation { field: String, detail: String },

    #[error("sealed/holdout or out-of-scope path blocked ('{path}'): {detail}")]
    SealedPathBlocked { path: String, detail: String },

    #[error("lock ownership conflict on '{path}': {detail}")]
    LockOwnershipConflict { path: String, detail: String },

    #[error("state transition denied from {from_state} on '{action}': {reason}")]
    StateTransitionDenied {
        from_state: String,
        action: String,
        reason: String,
    },

    #[error(
        "post-return re-seal permanently forbidden for ({program_id}, {panel_id}): prior attempt '{prior_attempt_id}' touched returns at {returns_touched_utc}"
    )]
    PostReturnResealForbidden {
        program_id: String,
        panel_id: String,
        prior_attempt_id: String,
        returns_touched_utc: String,
    },

    #[error(
        "retired panel re-seal permanently forbidden for ({program_id}, {panel_id}): prior attempt '{prior_attempt_id}' retired panel at {settled_utc}"
    )]
    PanelRetiredResealForbidden {
        program_id: String,
        panel_id: String,
        prior_attempt_id: String,
        settled_utc: String,
    },

    #[error(
        "data domain re-seal permanently forbidden for '{requested_domain}' (blocked by {blocked_by}): {reason}"
    )]
    DomainRetiredResealForbidden {
        requested_domain: String,
        blocked_by: String,
        reason: String,
    },

    #[error(
        "economic thresholds mismatch at settlement [{incident_id}] (expected sha256 {expected_sha256}, actual {actual_sha256}; manifest: {})",
        manifest_path.display()
    )]
    ThresholdsMismatch {
        incident_id: String,
        expected_sha256: String,
        actual_sha256: String,
        manifest_path: PathBuf,
    },

    #[error("attempt_history.jsonl integrity violation at '{path}' line {line}: {detail}")]
    AttemptHistoryTampered {
        path: String,
        line: usize,
        detail: String,
    },

    #[error("trials_v7.jsonl integrity violation at '{path}' line {line}: {detail}")]
    TrialsLedgerTampered {
        path: String,
        line: usize,
        detail: String,
    },

    #[error("candidates must be batch-registered before '{action}'")]
    CandidatesNotRegistered { action: String },

    #[error("invalid pre-return candidate batch: {detail}")]
    InvalidCandidateBatch { detail: String },

    #[error("post-return or post-lock candidate registration denied: {detail}")]
    PostReturnRegistrationDenied { detail: String },

    #[error("returns access token mismatch: {detail}")]
    ReturnsAccessTokenMismatch { detail: String },

    #[error("one-shot nonce violation: {detail}")]
    NonceViolation { detail: String },

    #[error(
        "runtime integrity breach [{incident_id}] on {invariant}: {detail} (manifest: {})",
        manifest_path.display()
    )]
    RuntimeIntegrityBreach {
        incident_id: String,
        invariant: String,
        detail: String,
        manifest_path: PathBuf,
    },

    #[error(
        "pre-custodian abort [{incident_id}]: {reason} (manifest: {})",
        manifest_path.display()
    )]
    PreCustodianAbort {
        incident_id: String,
        reason: String,
        manifest_path: PathBuf,
    },

    #[error("terminal forensic hold active [{incident_id}]: {reason}")]
    ForensicHoldActive { incident_id: String, reason: String },

    #[error(
        "checked i128 overflow in {operation} ({lhs}, {rhs}); cumulative overflows={overflow_count}"
    )]
    FixedPointOverflow {
        operation: String,
        lhs: i128,
        rhs: i128,
        overflow_count: u64,
    },

    #[error("host resource/process probe failed: {detail}")]
    HostProbeFailed { detail: String },

    #[error("digest mismatch on '{artifact}': expected {expected}, actual {actual}")]
    HashMismatch {
        artifact: String,
        expected: String,
        actual: String,
    },
}
