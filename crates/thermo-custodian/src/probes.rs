use crate::canonical::{
    DateScanPolicy, HARD_MAX_DATE_YYYYMMDD, ScannedFileDateBounds, canonical_sha256,
    check_no_bracketed_g6_token, format_utc_rfc3339, guard_non_sealed_path,
    has_forbidden_data_path_pattern, require_finite, run_command_with_timeout,
    scan_bytes_with_policy, sha256_file, sha256_hex, validate_binary_extracted_timestamps,
    validate_sha256_hex, validate_utc_datetime_ceiling, validate_utc_rfc3339_ceiling,
};
use crate::error::CustodianError;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Default minimum free virtual memory required before opening a custodian (`3 GiB`).
pub const DEFAULT_MIN_FREE_VIRT_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// Canonical `probe_kind` identifier for the live production Windows CIM probe (`P1-4`).
pub const PRODUCTION_HOST_PROBE_KIND: &str = "WindowsHostResourceProbe";

/// Canonical `probe_kind` identifier for the feature-gated mock host probe (`P1-4`).
#[cfg(any(test, feature = "test-mocks"))]
pub const MOCK_HOST_PROBE_KIND: &str = "MockHostResourceProbe";

/// Validate a recorded or live `HostResourceProbe::probe_kind()` identifier (`P1-4`).
///
/// - Production builds (`not(any(test, feature = "test-mocks"))`) strictly accept ONLY
///   `WindowsHostResourceProbe`.
/// - Test / `test-mocks` builds accept ONLY `WindowsHostResourceProbe` or
///   `MockHostResourceProbe`.
/// - Empty, whitespace-padded, or unknown probe identifiers are rejected in ALL builds.
pub fn validate_probe_kind(probe_kind: &str) -> Result<(), (&'static str, String)> {
    let trimmed = probe_kind.trim();
    if trimmed.is_empty() || trimmed != probe_kind {
        return Err((
            "HOST_PROBE_KIND_VALID",
            format!("probe_kind must be a non-empty canonical identifier, got '{probe_kind}'"),
        ));
    }
    #[cfg(not(any(test, feature = "test-mocks")))]
    {
        if probe_kind != PRODUCTION_HOST_PROBE_KIND {
            return Err((
                "HOST_PROBE_KIND_VALID",
                format!(
                    "production build requires probe_kind '{PRODUCTION_HOST_PROBE_KIND}', got '{probe_kind}'"
                ),
            ));
        }
    }
    #[cfg(any(test, feature = "test-mocks"))]
    {
        if probe_kind != PRODUCTION_HOST_PROBE_KIND && probe_kind != MOCK_HOST_PROBE_KIND {
            return Err((
                "HOST_PROBE_KIND_VALID",
                format!(
                    "unrecognized host probe_kind '{probe_kind}'; expected '{PRODUCTION_HOST_PROBE_KIND}' or '{MOCK_HOST_PROBE_KIND}'"
                ),
            ));
        }
    }
    Ok(())
}

/// Audit record for a permitted file read through `ScopedPathAuditor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenedFileAudit {
    pub canonical_path: String,
    pub sha256: String,
    pub byte_len: u64,
}

/// Audit record for a blocked file/path access attempt through `ScopedPathAuditor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedPathAudit {
    pub requested_path: String,
    pub reason: String,
}

/// Safe-Rust file access wrapper that canonicalizes/normalizes every path, rejects and
/// permanently counts any path outside configured `allowed_roots` OR matching `2026` /
/// `holdout` / `sealed` patterns, and hashes every permitted read (`Repair #4`).
/// Deliberately non-`Clone` (`X-14 P2-1`) so monotonic taint counters cannot be snapshotted.
#[derive(Debug)]
pub struct ScopedPathAuditor {
    allowed_roots: Vec<PathBuf>,
    opened_files: Vec<OpenedFileAudit>,
    blocked_attempts: Vec<BlockedPathAudit>,
    sealed_or_holdout_paths_touched: usize,
    max_observed_data_date: Option<NaiveDate>,
    max_observed_data_timestamp_utc: Option<DateTime<Utc>>,
    date_ceiling_breaches_observed: usize,
    undated_reads_observed: usize,
    bound_history_entry_sha256: Option<String>,
}

impl ScopedPathAuditor {
    pub fn new(allowed_roots: Vec<PathBuf>) -> Result<Self, CustodianError> {
        if allowed_roots.is_empty() {
            return Err(CustodianError::ContractValidation {
                field: "allowed_roots".to_owned(),
                detail: "ScopedPathAuditor requires at least one allowed root directory".to_owned(),
            });
        }
        let mut canonical_roots = Vec::with_capacity(allowed_roots.len());
        for root in allowed_roots {
            if has_forbidden_data_path_pattern(&root) {
                return Err(CustodianError::SealedPathBlocked {
                    path: root.display().to_string(),
                    detail: "allowed_root matches forbidden 2026/holdout/sealed pattern".to_owned(),
                });
            }
            let canon = fs::canonicalize(&root).map_err(|e| CustodianError::Io {
                path: root.display().to_string(),
                message: format!("canonicalize allowed root: {e}"),
            })?;
            if has_forbidden_data_path_pattern(&canon) {
                return Err(CustodianError::SealedPathBlocked {
                    path: canon.display().to_string(),
                    detail: "canonical allowed_root matches forbidden 2026/holdout/sealed pattern"
                        .to_owned(),
                });
            }
            if !canon.is_dir() {
                return Err(CustodianError::ContractValidation {
                    field: "allowed_roots".to_owned(),
                    detail: format!("allowed root '{}' is not a directory", canon.display()),
                });
            }
            canonical_roots.push(canon);
        }
        Ok(Self {
            allowed_roots: canonical_roots,
            opened_files: Vec::new(),
            blocked_attempts: Vec::new(),
            sealed_or_holdout_paths_touched: 0,
            max_observed_data_date: None,
            max_observed_data_timestamp_utc: None,
            date_ceiling_breaches_observed: 0,
            undated_reads_observed: 0,
            bound_history_entry_sha256: None,
        })
    }

    /// Construct a `ScopedPathAuditor` explicitly bound up front to a minted
    /// `ReturnsAccessToken`'s `history_entry_sha256` (`P1-B`).
    pub fn new_for_token(
        allowed_roots: Vec<PathBuf>,
        token: &crate::custodian::ReturnsAccessToken,
    ) -> Result<Self, CustodianError> {
        let mut auditor = Self::new(allowed_roots)?;
        auditor.bound_history_entry_sha256 = Some(token.history_entry_sha256().to_owned());
        Ok(auditor)
    }

    pub(crate) fn bind_or_verify_token_history_sha256(
        &mut self,
        history_entry_sha256: &str,
    ) -> Result<(), CustodianError> {
        match &self.bound_history_entry_sha256 {
            None => {
                self.bound_history_entry_sha256 = Some(history_entry_sha256.to_owned());
                Ok(())
            }
            Some(existing) if existing == history_entry_sha256 => Ok(()),
            Some(existing) => Err(CustodianError::ReturnsAccessTokenMismatch {
                detail: format!(
                    "ScopedPathAuditor already bound to token history_entry_sha256 '{existing}', cannot reuse with '{history_entry_sha256}'"
                ),
            }),
        }
    }

    fn record_block(&mut self, path: &Path, reason: String) -> CustodianError {
        self.sealed_or_holdout_paths_touched =
            self.sealed_or_holdout_paths_touched.saturating_add(1);
        self.blocked_attempts.push(BlockedPathAudit {
            requested_path: path.display().to_string(),
            reason: reason.clone(),
        });
        CustodianError::SealedPathBlocked {
            path: path.display().to_string(),
            detail: reason,
        }
    }

    fn is_within_allowed_roots(&self, candidate: &Path) -> bool {
        let cand_norm = normalize_path_key(candidate);
        self.allowed_roots.iter().any(|root| {
            let root_norm = normalize_path_key(root);
            if cand_norm == root_norm {
                return true;
            }
            let mut prefix = root_norm;
            if !prefix.ends_with('/') {
                prefix.push('/');
            }
            cand_norm.starts_with(&prefix)
        })
    }

    fn resolve_and_validate(&mut self, path: &Path) -> Result<PathBuf, CustodianError> {
        if has_forbidden_data_path_pattern(path) {
            return Err(self.record_block(
                path,
                "raw path matches forbidden 2026/holdout/sealed pattern".to_owned(),
            ));
        }

        // Inspect symlinks along existing ancestors before canonicalizing.
        let mut cursor: Option<&Path> = Some(path);
        let mut deepest_existing: Option<&Path> = None;
        while let Some(cur) = cursor {
            if cur.as_os_str().is_empty() {
                break;
            }
            if let Ok(meta) = fs::symlink_metadata(cur) {
                if deepest_existing.is_none() {
                    deepest_existing = Some(cur);
                }
                if meta.file_type().is_symlink() {
                    match fs::read_link(cur) {
                        Ok(target) => {
                            if has_forbidden_data_path_pattern(&target) {
                                return Err(self.record_block(
                                    path,
                                    format!(
                                        "symlink target '{}' matches forbidden 2026/holdout/sealed pattern",
                                        target.display()
                                    ),
                                ));
                            }
                        }
                        Err(_) => {
                            return Err(self.record_block(
                                path,
                                "unreadable symlink blocked fail-closed".to_owned(),
                            ));
                        }
                    }
                }
            }
            cursor = cur.parent();
        }

        let resolved = if path.exists() {
            fs::canonicalize(path).map_err(|e| CustodianError::Io {
                path: path.display().to_string(),
                message: format!("canonicalize path: {e}"),
            })?
        } else if let Some(existing) = deepest_existing {
            let mut base = fs::canonicalize(existing).map_err(|e| CustodianError::Io {
                path: existing.display().to_string(),
                message: format!("canonicalize ancestor: {e}"),
            })?;
            let suffix = path.strip_prefix(existing).unwrap_or(Path::new(""));
            for comp in suffix.components() {
                match comp {
                    Component::Normal(part) => base.push(part),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(self.record_block(
                            path,
                            "non-normalized traversal component outside allowed root".to_owned(),
                        ));
                    }
                }
            }
            base
        } else {
            return Err(self.record_block(
                path,
                "path has no existing ancestor inside configured allowed roots".to_owned(),
            ));
        };

        if has_forbidden_data_path_pattern(&resolved) {
            return Err(self.record_block(
                path,
                format!(
                    "canonical path '{}' matches forbidden 2026/holdout/sealed pattern",
                    resolved.display()
                ),
            ));
        }
        if !self.is_within_allowed_roots(&resolved) {
            return Err(self.record_block(
                path,
                format!(
                    "canonical path '{}' lies outside configured allowed_roots",
                    resolved.display()
                ),
            ));
        }
        Ok(resolved)
    }

    /// Validate a path without reading it (counts any forbidden/out-of-scope attempt).
    pub fn audit_path(&mut self, path: &Path) -> Result<PathBuf, CustodianError> {
        self.resolve_and_validate(path)
    }

    /// Read raw file bytes through the allowlist/2026/holdout/sealed barrier and record SHA-256.
    /// Because `read_bytes` does NOT scan date bounds (`P1-B`), any call monotonically taints
    /// `undated_reads_observed` so this auditor fails `date_ceiling_ok` at settlement.
    pub fn read_bytes(&mut self, path: &Path) -> Result<Vec<u8>, CustodianError> {
        let canon = self.resolve_and_validate(path)?;
        let bytes = fs::read(&canon).map_err(|e| CustodianError::Io {
            path: canon.display().to_string(),
            message: e.to_string(),
        })?;
        let byte_len = u64::try_from(bytes.len()).map_err(|_| CustodianError::Io {
            path: canon.display().to_string(),
            message: "file size overflow".to_owned(),
        })?;
        self.undated_reads_observed = self.undated_reads_observed.saturating_add(1);
        self.opened_files.push(OpenedFileAudit {
            canonical_path: canon.display().to_string(),
            sha256: sha256_hex(&bytes),
            byte_len,
        });
        Ok(bytes)
    }

    pub(crate) fn record_date_ceiling_breach(&mut self) {
        self.date_ceiling_breaches_observed = self.date_ceiling_breaches_observed.saturating_add(1);
    }

    /// Read return file bytes strictly through the allowlist/2026/holdout/sealed barrier,
    /// record SHA-256, and directly scan the opened file bytes using `DateScanPolicy`
    /// (`pub(crate)` so forward returns MUST pass through `PreregCustodian`).
    pub(crate) fn read_dated_bytes_with_policy(
        &mut self,
        path: &Path,
        scope_max_utc: DateTime<Utc>,
        policy: &DateScanPolicy,
    ) -> Result<(Vec<u8>, ScannedFileDateBounds, String), CustodianError> {
        let canon = self.resolve_and_validate(path)?;
        let bytes = fs::read(&canon).map_err(|e| CustodianError::Io {
            path: canon.display().to_string(),
            message: e.to_string(),
        })?;
        let byte_len = u64::try_from(bytes.len()).map_err(|_| CustodianError::Io {
            path: canon.display().to_string(),
            message: "file size overflow".to_owned(),
        })?;
        let digest = sha256_hex(&bytes);
        self.opened_files.push(OpenedFileAudit {
            canonical_path: canon.display().to_string(),
            sha256: digest.clone(),
            byte_len,
        });
        match scan_bytes_with_policy(
            &bytes,
            scope_max_utc,
            policy,
            "scoped_path_auditor.read_dated_bytes",
        ) {
            Ok(bounds) => {
                self.max_observed_data_date = Some(
                    self.max_observed_data_date
                        .map_or(bounds.max_date, |prev| prev.max(bounds.max_date)),
                );
                self.max_observed_data_timestamp_utc = Some(
                    self.max_observed_data_timestamp_utc
                        .map_or(bounds.max_timestamp_utc, |prev| {
                            prev.max(bounds.max_timestamp_utc)
                        }),
                );
                Ok((bytes, bounds, digest))
            }
            Err(err @ CustodianError::DateCeilingViolation { .. }) => {
                self.date_ceiling_breaches_observed =
                    self.date_ceiling_breaches_observed.saturating_add(1);
                Err(err)
            }
            Err(err @ CustodianError::SealedPathBlocked { .. }) => {
                self.sealed_or_holdout_paths_touched =
                    self.sealed_or_holdout_paths_touched.saturating_add(1);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Read binary/non-UTF-8 market data bytes (e.g., `.dbn`, `.dbn.zst`, `.f32`) through the
    /// path firewall and SHA-256 audit log, validating timestamps extracted by a caller-supplied
    /// deterministic decoder against `scope_max_utc` and `< 2026-01-01`.
    pub(crate) fn read_binary_dated_bytes<F>(
        &mut self,
        path: &Path,
        scope_max_utc: DateTime<Utc>,
        extractor: F,
    ) -> Result<(Vec<u8>, ScannedFileDateBounds, String), CustodianError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<DateTime<Utc>>, String>,
    {
        let canon = self.resolve_and_validate(path)?;
        let bytes = fs::read(&canon).map_err(|e| CustodianError::Io {
            path: canon.display().to_string(),
            message: e.to_string(),
        })?;
        let byte_len = u64::try_from(bytes.len()).map_err(|_| CustodianError::Io {
            path: canon.display().to_string(),
            message: "file size overflow".to_owned(),
        })?;
        let digest = sha256_hex(&bytes);
        self.opened_files.push(OpenedFileAudit {
            canonical_path: canon.display().to_string(),
            sha256: digest.clone(),
            byte_len,
        });
        let timestamps = extractor(&bytes).map_err(|detail| {
            self.date_ceiling_breaches_observed =
                self.date_ceiling_breaches_observed.saturating_add(1);
            CustodianError::DateCeilingViolation {
                field: "scoped_path_auditor.read_binary_dated_bytes".to_owned(),
                detail: format!("binary timestamp extraction failed: {detail}"),
            }
        })?;
        match validate_binary_extracted_timestamps(
            &timestamps,
            scope_max_utc,
            "scoped_path_auditor.read_binary_dated_bytes",
        ) {
            Ok(bounds) => {
                self.max_observed_data_date = Some(
                    self.max_observed_data_date
                        .map_or(bounds.max_date, |prev| prev.max(bounds.max_date)),
                );
                self.max_observed_data_timestamp_utc = Some(
                    self.max_observed_data_timestamp_utc
                        .map_or(bounds.max_timestamp_utc, |prev| {
                            prev.max(bounds.max_timestamp_utc)
                        }),
                );
                Ok((bytes, bounds, digest))
            }
            Err(err @ CustodianError::DateCeilingViolation { .. }) => {
                self.date_ceiling_breaches_observed =
                    self.date_ceiling_breaches_observed.saturating_add(1);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub fn opened_files(&self) -> &[OpenedFileAudit] {
        &self.opened_files
    }

    pub fn blocked_attempts(&self) -> &[BlockedPathAudit] {
        &self.blocked_attempts
    }

    /// Monotonic measured count of blocked sealed/holdout/2026/out-of-root path touches.
    pub fn sealed_or_holdout_paths_touched(&self) -> usize {
        self.sealed_or_holdout_paths_touched
    }

    /// Maximum date directly observed in files opened via `read_dated_bytes`.
    pub fn max_observed_data_date(&self) -> Option<NaiveDate> {
        self.max_observed_data_date
    }

    /// Maximum UTC timestamp directly observed in files opened via `read_dated_bytes`.
    pub fn max_observed_data_timestamp_utc(&self) -> Option<DateTime<Utc>> {
        self.max_observed_data_timestamp_utc
    }

    /// Monotonic measured count of file-content date ceiling violations observed.
    pub fn date_ceiling_breaches_observed(&self) -> usize {
        self.date_ceiling_breaches_observed
    }

    /// Monotonic count of undated `read_bytes` calls (`P1-B`: non-zero fails `date_ceiling_ok`).
    pub fn undated_reads_observed(&self) -> usize {
        self.undated_reads_observed
    }

    /// `ReturnsAccessToken` history entry SHA-256 this auditor is bound to (`P1-B`).
    pub fn bound_history_entry_sha256(&self) -> Option<&str> {
        self.bound_history_entry_sha256.as_deref()
    }
}

fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    if cfg!(windows) {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_owned()
    }
}

/// Real checked `i128` fixed-point accumulator whose monotonic `overflow_count` feeds directly
/// into `MeasuredRuntimeProof` (`Repair #4`). Cannot be reset or cloned after creation (`X-14 P2-1`).
#[derive(Debug)]
pub struct CheckedFixedPointAccumulator {
    value: i128,
    overflow_count: u64,
    operations_count: u64,
    last_overflow_detail: Option<String>,
}

impl CheckedFixedPointAccumulator {
    pub fn new(initial_value: i128) -> Self {
        Self {
            value: initial_value,
            overflow_count: 0,
            operations_count: 0,
            last_overflow_detail: None,
        }
    }

    fn record_overflow(&mut self, operation: &str, lhs: i128, rhs: i128) -> CustodianError {
        self.overflow_count = self.overflow_count.saturating_add(1);
        let detail = format!("{operation}({lhs}, {rhs}) overflowed i128");
        self.last_overflow_detail = Some(detail);
        CustodianError::FixedPointOverflow {
            operation: operation.to_owned(),
            lhs,
            rhs,
            overflow_count: self.overflow_count,
        }
    }

    pub fn checked_add(&mut self, rhs: i128) -> Result<i128, CustodianError> {
        self.operations_count = self.operations_count.saturating_add(1);
        match self.value.checked_add(rhs) {
            Some(next) => {
                self.value = next;
                Ok(next)
            }
            None => Err(self.record_overflow("checked_add", self.value, rhs)),
        }
    }

    pub fn checked_sub(&mut self, rhs: i128) -> Result<i128, CustodianError> {
        self.operations_count = self.operations_count.saturating_add(1);
        match self.value.checked_sub(rhs) {
            Some(next) => {
                self.value = next;
                Ok(next)
            }
            None => Err(self.record_overflow("checked_sub", self.value, rhs)),
        }
    }

    pub fn checked_mul(&mut self, rhs: i128) -> Result<i128, CustodianError> {
        self.operations_count = self.operations_count.saturating_add(1);
        match self.value.checked_mul(rhs) {
            Some(next) => {
                self.value = next;
                Ok(next)
            }
            None => Err(self.record_overflow("checked_mul", self.value, rhs)),
        }
    }

    pub fn checked_scale(
        &mut self,
        numerator: i128,
        denominator: i128,
    ) -> Result<i128, CustodianError> {
        self.operations_count = self.operations_count.saturating_add(1);
        if denominator == 0 {
            return Err(self.record_overflow("checked_scale_div_zero", self.value, denominator));
        }
        let prod = match self.value.checked_mul(numerator) {
            Some(v) => v,
            None => return Err(self.record_overflow("checked_scale_mul", self.value, numerator)),
        };
        match prod.checked_div(denominator) {
            Some(next) => {
                self.value = next;
                Ok(next)
            }
            None => Err(self.record_overflow("checked_scale_div", prod, denominator)),
        }
    }

    pub fn value(&self) -> i128 {
        self.value
    }

    pub fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    pub fn operations_count(&self) -> u64 {
        self.operations_count
    }

    pub fn last_overflow_detail(&self) -> Option<&str> {
        self.last_overflow_detail.as_deref()
    }
}

/// Snapshot of a live child process observed by `HostResourceProbe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildProcessInfo {
    pub pid: u32,
    pub name: String,
    pub creation_utc: String,
    pub command_line: String,
}

/// Measured host virtual memory and live child-process count (`Repair #4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostResourceSample {
    pub free_virt_bytes: u64,
    pub parent_pid: u32,
    pub active_child_processes: usize,
    pub children: Vec<ChildProcessInfo>,
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed host resource & child-process probe trait (`Repair #4` + `P1-4`).
/// Cannot be implemented outside `thermo-custodian`, preventing external callers from
/// spoofing `WindowsHostResourceProbe` in production builds.
pub trait HostResourceProbe: sealed::Sealed + Send + Sync {
    fn probe_kind(&self) -> &'static str;
    fn sample_host_resources(&self, parent_pid: u32) -> Result<HostResourceSample, CustodianError>;
}

/// Real Windows production probe using `Get-CimInstance Win32_OperatingSystem` and
/// `Get-CimInstance Win32_Process -Filter "ParentProcessId = <parent_pid>"`, excluding the
/// probe PowerShell itself (`$PID`) and reaping it via bounded-timeout wait before returning.
#[derive(Debug, Clone)]
pub struct WindowsHostResourceProbe {
    timeout: Duration,
}

impl WindowsHostResourceProbe {
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(60),
        }
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Default for WindowsHostResourceProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl sealed::Sealed for WindowsHostResourceProbe {}

impl HostResourceProbe for WindowsHostResourceProbe {
    fn probe_kind(&self) -> &'static str {
        PRODUCTION_HOST_PROBE_KIND
    }

    fn sample_host_resources(&self, parent_pid: u32) -> Result<HostResourceSample, CustodianError> {
        let script = format!(
            "$ErrorActionPreference='Stop'; \
             $os = Get-CimInstance Win32_OperatingSystem; \
             $freeBytes = [uint64]$os.FreeVirtualMemory * 1024; \
             $procs = @(Get-CimInstance Win32_Process -Filter \"ParentProcessId = {parent_pid}\" | Where-Object {{ $_.ProcessId -ne $PID }}); \
             $items = @(); \
             foreach ($p in $procs) {{ \
               $items += [PSCustomObject]@{{ \
                 pid = [uint32]$p.ProcessId; \
                 name = [string]$p.Name; \
                 creation_utc = if ($p.CreationDate) {{ $p.CreationDate.ToUniversalTime().ToString('o') }} else {{ '' }}; \
                 command_line = if ($p.CommandLine) {{ [string]$p.CommandLine }} else {{ '' }} \
               }} \
             }}; \
             [PSCustomObject]@{{ \
               free_virt_bytes = $freeBytes; \
               active_child_processes = $items.Count; \
               children = $items \
             }} | ConvertTo-Json -Compress -Depth 4"
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        let output = run_command_with_timeout(cmd, self.timeout)?;
        if output.exit_code != Some(0) {
            let stderr_text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(CustodianError::HostProbeFailed {
                detail: format!(
                    "Windows CIM probe exited with {:?}: {stderr_text}",
                    output.exit_code
                ),
            });
        }
        let stdout_text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let parsed: Value =
            serde_json::from_str(&stdout_text).map_err(|e| CustodianError::HostProbeFailed {
                detail: format!("failed to parse CIM JSON '{stdout_text}': {e}"),
            })?;
        let free_virt_bytes = parsed
            .get("free_virt_bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| CustodianError::HostProbeFailed {
                detail: "CIM JSON missing u64 free_virt_bytes".to_owned(),
            })?;

        let mut children = Vec::new();
        if let Some(raw_children) = parsed.get("children") {
            match raw_children {
                Value::Array(arr) => {
                    for item in arr {
                        let info: ChildProcessInfo =
                            serde_json::from_value(item.clone()).map_err(|e| {
                                CustodianError::HostProbeFailed {
                                    detail: format!("invalid ChildProcessInfo item: {e}"),
                                }
                            })?;
                        children.push(info);
                    }
                }
                Value::Object(_) => {
                    // Windows PowerShell 5.1 occasionally collapses 1-element arrays to a single JSON object.
                    let info: ChildProcessInfo = serde_json::from_value(raw_children.clone())
                        .map_err(|e| CustodianError::HostProbeFailed {
                            detail: format!("invalid single ChildProcessInfo object: {e}"),
                        })?;
                    children.push(info);
                }
                Value::Null => {}
                other => {
                    return Err(CustodianError::HostProbeFailed {
                        detail: format!("unexpected children JSON shape: {other}"),
                    });
                }
            }
        }
        let reported_count = parsed
            .get("active_child_processes")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(children.len());
        let active_child_processes = reported_count.max(children.len());

        Ok(HostResourceSample {
            free_virt_bytes,
            parent_pid,
            active_child_processes,
            children,
        })
    }
}

/// Deterministic mock host resource probe for OOM and leaked-child testing (`Repair #4` + `P1-4`).
/// Excluded from default production builds (`#[cfg(any(test, feature = "test-mocks"))]`).
#[cfg(any(test, feature = "test-mocks"))]
#[derive(Debug, Clone)]
pub struct MockHostResourceProbe {
    free_virt_bytes: u64,
    children: Vec<ChildProcessInfo>,
    custom_probe_kind: Option<&'static str>,
}

#[cfg(any(test, feature = "test-mocks"))]
impl MockHostResourceProbe {
    pub fn clean(free_virt_bytes: u64) -> Self {
        Self {
            free_virt_bytes,
            children: Vec::new(),
            custom_probe_kind: None,
        }
    }

    pub fn with_children(free_virt_bytes: u64, children: Vec<ChildProcessInfo>) -> Self {
        Self {
            free_virt_bytes,
            children,
            custom_probe_kind: None,
        }
    }

    /// Construct a test-only mock probe with a custom `probe_kind` label to exercise
    /// fail-closed rejection of unknown/blank probe labels without unsealing `HostResourceProbe`.
    pub fn with_custom_kind(free_virt_bytes: u64, custom_kind: &'static str) -> Self {
        Self {
            free_virt_bytes,
            children: Vec::new(),
            custom_probe_kind: Some(custom_kind),
        }
    }
}

#[cfg(any(test, feature = "test-mocks"))]
impl sealed::Sealed for MockHostResourceProbe {}

#[cfg(any(test, feature = "test-mocks"))]
impl HostResourceProbe for MockHostResourceProbe {
    fn probe_kind(&self) -> &'static str {
        self.custom_probe_kind.unwrap_or(MOCK_HOST_PROBE_KIND)
    }

    fn sample_host_resources(&self, parent_pid: u32) -> Result<HostResourceSample, CustodianError> {
        Ok(HostResourceSample {
            free_virt_bytes: self.free_virt_bytes,
            parent_pid,
            active_child_processes: self.children.len(),
            children: self.children.clone(),
        })
    }
}

/// Pure cryptographic/system runtime integrity snapshot (`Repair #1` & `Repair #4`).
/// Contains ZERO economic metrics (turnover/friction/Sharpe live strictly in `EconomicKillSwitches`).
/// Fields are crate-private (`pub(crate)`) with read-only getters so external callers cannot forge
/// a struct literal outside `RuntimeProbeHarness::measure_and_seal(...)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIntegritySnapshot {
    pub(crate) trading_days_evaluated: usize,
    pub(crate) nav_conservation_ok: bool,
    pub(crate) max_daily_nav_conservation_error: f64,
    pub(crate) nav_tolerance: f64,
    pub(crate) admm_residual_ok: bool,
    pub(crate) admm_max_residual: Option<f64>,
    pub(crate) admm_tolerance: Option<f64>,
    pub(crate) date_ceiling_ok: bool,
    pub(crate) max_date_observed_utc: String,
    pub(crate) scope_max_date_utc: String,
    pub(crate) sealed_or_holdout_paths_touched: usize,
    pub(crate) opened_file_count: usize,
    pub(crate) auditor_history_entry_sha256: Option<String>,
    pub(crate) active_child_processes: usize,
    pub(crate) free_virt_bytes: u64,
    pub(crate) probe_kind: String,
    pub(crate) i128_overflow_count: u64,
    pub(crate) report_artifact_sha256: String,
    pub(crate) measured_utc: String,
}

impl RuntimeIntegritySnapshot {
    pub fn trading_days_evaluated(&self) -> usize {
        self.trading_days_evaluated
    }

    pub fn nav_conservation_ok(&self) -> bool {
        self.nav_conservation_ok
    }

    pub fn max_daily_nav_conservation_error(&self) -> f64 {
        self.max_daily_nav_conservation_error
    }

    pub fn nav_tolerance(&self) -> f64 {
        self.nav_tolerance
    }

    pub fn admm_residual_ok(&self) -> bool {
        self.admm_residual_ok
    }

    pub fn admm_max_residual(&self) -> Option<f64> {
        self.admm_max_residual
    }

    pub fn admm_tolerance(&self) -> Option<f64> {
        self.admm_tolerance
    }

    pub fn auditor_history_entry_sha256(&self) -> Option<&str> {
        self.auditor_history_entry_sha256.as_deref()
    }

    pub fn date_ceiling_ok(&self) -> bool {
        self.date_ceiling_ok
    }

    pub fn max_date_observed_utc(&self) -> &str {
        &self.max_date_observed_utc
    }

    pub fn scope_max_date_utc(&self) -> &str {
        &self.scope_max_date_utc
    }

    pub fn sealed_or_holdout_paths_touched(&self) -> usize {
        self.sealed_or_holdout_paths_touched
    }

    pub fn opened_file_count(&self) -> usize {
        self.opened_file_count
    }

    pub fn active_child_processes(&self) -> usize {
        self.active_child_processes
    }

    pub fn free_virt_bytes(&self) -> u64 {
        self.free_virt_bytes
    }

    pub fn probe_kind(&self) -> &str {
        &self.probe_kind
    }

    /// Strict production-only check rejecting mock or unknown host probes even under `test-mocks`.
    pub fn require_production_probe(&self) -> Result<(), (&'static str, String)> {
        if self.probe_kind == PRODUCTION_HOST_PROBE_KIND {
            Ok(())
        } else {
            Err((
                "PRODUCTION_HOST_PROBE_REQUIRED",
                format!(
                    "production host probe '{PRODUCTION_HOST_PROBE_KIND}' required, got '{}'",
                    self.probe_kind
                ),
            ))
        }
    }

    pub fn i128_overflow_count(&self) -> u64 {
        self.i128_overflow_count
    }

    pub fn report_artifact_sha256(&self) -> &str {
        &self.report_artifact_sha256
    }

    pub fn measured_utc(&self) -> &str {
        &self.measured_utc
    }

    /// Returns `Ok(())` only if every cryptographic/system integrity invariant holds.
    /// Returns `Err((invariant_name, detail))` on the first violated invariant.
    pub fn check_all_clean(&self) -> Result<(), (&'static str, String)> {
        validate_probe_kind(&self.probe_kind)?;
        if self.trading_days_evaluated == 0 {
            return Err((
                "TRADING_DAYS_GT_0",
                "zero trading days evaluated".to_owned(),
            ));
        }
        if !self.nav_conservation_ok
            || !self.max_daily_nav_conservation_error.is_finite()
            || !self.nav_tolerance.is_finite()
            || self.max_daily_nav_conservation_error < 0.0
            || self.nav_tolerance <= 0.0
            || self.max_daily_nav_conservation_error > self.nav_tolerance
        {
            return Err((
                "NAV_CONSERVATION",
                format!(
                    "nav_conservation_ok={} error={:.3e} tol={:.3e}",
                    self.nav_conservation_ok,
                    self.max_daily_nav_conservation_error,
                    self.nav_tolerance
                ),
            ));
        }
        match (self.admm_max_residual, self.admm_tolerance) {
            (None, None) => {
                if !self.admm_residual_ok {
                    return Err((
                        "ADMM_RESIDUAL",
                        "admm_residual_ok=false with optional ADMM disabled".to_owned(),
                    ));
                }
            }
            (Some(res), Some(tol)) => {
                if !self.admm_residual_ok
                    || !res.is_finite()
                    || !tol.is_finite()
                    || res < 0.0
                    || tol <= 0.0
                    || res > tol
                {
                    return Err((
                        "ADMM_RESIDUAL",
                        format!(
                            "admm_residual_ok={} residual={:.3e} tol={:.3e}",
                            self.admm_residual_ok, res, tol
                        ),
                    ));
                }
            }
            (res, tol) => {
                return Err((
                    "ADMM_RESIDUAL",
                    format!("incomplete optional ADMM pair: residual={res:?}, tol={tol:?}"),
                ));
            }
        }
        if self.sealed_or_holdout_paths_touched != 0 {
            return Err((
                "ZERO_SEALED_OR_HOLDOUT_PATHS_TOUCHED",
                format!(
                    "{} forbidden or out-of-scope path access attempts recorded",
                    self.sealed_or_holdout_paths_touched
                ),
            ));
        }
        if !self.date_ceiling_ok {
            return Err((
                "DATE_CEILING_LE_2025_12_31",
                format!(
                    "max_date_observed_utc='{}' failed scanned date ceiling '{}'",
                    self.max_date_observed_utc, self.scope_max_date_utc
                ),
            ));
        }
        // X-14 P2-4: Offline receipt verification also enforces P1-B snapshot invariants
        // (at least 1 audited file open, valid bound token SHA-256, and RFC3339 ceiling order).
        if self.opened_file_count == 0 {
            return Err((
                "OPENED_FILE_COUNT_GT_0",
                "zero audited return files opened in snapshot".to_owned(),
            ));
        }
        match &self.auditor_history_entry_sha256 {
            Some(bound) if validate_sha256_hex(bound, "auditor_history_entry_sha256").is_ok() => {}
            other => {
                return Err((
                    "AUDITOR_TOKEN_BINDING_MISSING",
                    format!("missing or invalid auditor_history_entry_sha256: {other:?}"),
                ));
            }
        }
        let obs_dt = validate_utc_rfc3339_ceiling(
            &self.max_date_observed_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "snapshot.max_date_observed_utc",
        )
        .map_err(|e| ("DATE_CEILING_LE_2025_12_31", e.to_string()))?;
        let scope_dt = validate_utc_rfc3339_ceiling(
            &self.scope_max_date_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "snapshot.scope_max_date_utc",
        )
        .map_err(|e| ("DATE_CEILING_LE_2025_12_31", e.to_string()))?;
        if obs_dt > scope_dt {
            return Err((
                "DATE_CEILING_LE_2025_12_31",
                format!(
                    "max_date_observed_utc='{}' exceeds scope_max_date_utc='{}'",
                    self.max_date_observed_utc, self.scope_max_date_utc
                ),
            ));
        }
        if self.active_child_processes != 0 {
            return Err((
                "ZERO_ACTIVE_CHILD_PROCESSES",
                format!(
                    "{} live child processes detected at evaluation close",
                    self.active_child_processes
                ),
            ));
        }
        if self.i128_overflow_count != 0 {
            return Err((
                "ZERO_I128_OVERFLOW",
                format!(
                    "{} checked i128 fixed-point overflows recorded",
                    self.i128_overflow_count
                ),
            ));
        }
        if validate_sha256_hex(&self.report_artifact_sha256, "report_artifact_sha256").is_err() {
            return Err((
                "REPORT_ARTIFACT_SHA256_VALID",
                format!(
                    "report artifact hash missing or invalid: '{}'",
                    self.report_artifact_sha256
                ),
            ));
        }
        Ok(())
    }
}

/// Non-forgeable runtime integrity proof whose private fields can ONLY be populated by
/// `RuntimeProbeHarness::measure_and_seal(...)` from live probes (`Repair #1` & `Repair #4`).
/// Deliberately does NOT implement `Deserialize` or expose a public struct constructor.
#[derive(Debug, Clone)]
pub struct MeasuredRuntimeProof {
    program_id: String,
    panel_id: String,
    attempt_id: String,
    snapshot: RuntimeIntegritySnapshot,
    proof_sha256: String,
}

impl MeasuredRuntimeProof {
    pub fn program_id(&self) -> &str {
        &self.program_id
    }

    pub fn panel_id(&self) -> &str {
        &self.panel_id
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub fn snapshot(&self) -> &RuntimeIntegritySnapshot {
        &self.snapshot
    }

    pub fn proof_sha256(&self) -> &str {
        &self.proof_sha256
    }

    pub fn check_all_clean(&self) -> Result<(), (&'static str, String)> {
        self.snapshot.check_all_clean()
    }

    pub fn bound_history_entry_sha256(&self) -> Option<&str> {
        self.snapshot.auditor_history_entry_sha256()
    }
}

/// Numerical & artifact inputs combined with live probe readings inside `RuntimeProbeHarness`.
#[derive(Debug, Clone)]
pub struct ProbeMeasurementInput {
    pub program_id: String,
    pub panel_id: String,
    pub attempt_id: String,
    pub trading_days_evaluated: usize,
    pub max_daily_nav_conservation_error: f64,
    pub nav_tolerance: f64,
    /// Optional ADMM optimizer residual check (`None` for non-optimizer strategies).
    pub admm_max_residual: Option<f64>,
    /// Optional ADMM optimizer residual tolerance (`None` for non-optimizer strategies).
    pub admm_tolerance: Option<f64>,
    pub max_date_observed_utc: DateTime<Utc>,
    pub scope_max_date_utc: DateTime<Utc>,
    pub report_artifact_path: PathBuf,
    pub measured_utc: DateTime<Utc>,
}

/// Factory for `MeasuredRuntimeProof`: collects real measurements from `ScopedPathAuditor`,
/// `CheckedFixedPointAccumulator`, `HostResourceProbe`, and on-disk report artifact hashing.
pub struct RuntimeProbeHarness;

impl RuntimeProbeHarness {
    pub fn measure_and_seal(
        input: &ProbeMeasurementInput,
        path_auditor: &ScopedPathAuditor,
        accumulator: &CheckedFixedPointAccumulator,
        host_probe: &dyn HostResourceProbe,
    ) -> Result<MeasuredRuntimeProof, CustodianError> {
        // Validate numerical errors are finite before embedding in JSON snapshot.
        let nav_err = require_finite(
            input.max_daily_nav_conservation_error,
            "max_daily_nav_conservation_error",
        )?;
        let nav_tol = require_finite(input.nav_tolerance, "nav_tolerance")?;
        let (admm_residual_ok, admm_max_residual, admm_tolerance) =
            match (input.admm_max_residual, input.admm_tolerance) {
                (None, None) => (true, None, None),
                (Some(res), Some(tol)) => {
                    let res_f = require_finite(res, "admm_max_residual")?;
                    let tol_f = require_finite(tol, "admm_tolerance")?;
                    (
                        res_f >= 0.0 && tol_f > 0.0 && res_f <= tol_f,
                        Some(res_f),
                        Some(tol_f),
                    )
                }
                (Some(res), None) => {
                    let res_f = require_finite(res, "admm_max_residual")?;
                    (false, Some(res_f), None)
                }
                (None, Some(tol)) => {
                    let tol_f = require_finite(tol, "admm_tolerance")?;
                    (false, None, Some(tol_f))
                }
            };

        let nav_conservation_ok = nav_err >= 0.0 && nav_tol > 0.0 && nav_err <= nav_tol;

        // P1-B: Fail closed unconditionally when no dated read has been scanned by
        // `ScopedPathAuditor` (or if any undated `read_bytes` call tainted the auditor).
        let (effective_max_date_observed_utc, has_scanned_date) =
            match path_auditor.max_observed_data_timestamp_utc() {
                Some(scanned_ts) => (input.max_date_observed_utc.max(scanned_ts), true),
                None => (input.max_date_observed_utc, false),
            };
        let scope_valid = validate_utc_datetime_ceiling(
            input.scope_max_date_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "scope_max_date_utc",
        )
        .is_ok();
        let obs_valid = validate_utc_datetime_ceiling(
            effective_max_date_observed_utc,
            HARD_MAX_DATE_YYYYMMDD,
            "max_date_observed_utc",
        )
        .is_ok();
        let date_ceiling_ok = has_scanned_date
            && path_auditor.undated_reads_observed() == 0
            && scope_valid
            && obs_valid
            && effective_max_date_observed_utc <= input.scope_max_date_utc
            && path_auditor.date_ceiling_breaches_observed() == 0;

        // Re-verify every recorded opened path passes non-sealed guard.
        let mut sealed_touches = path_auditor.sealed_or_holdout_paths_touched();
        for opened in path_auditor.opened_files() {
            if has_forbidden_data_path_pattern(Path::new(&opened.canonical_path)) {
                sealed_touches = sealed_touches.saturating_add(1);
            }
        }

        // Measure live host resources & active child processes for the current PID.
        let probe_kind = host_probe.probe_kind().to_owned();
        let host_sample = host_probe.sample_host_resources(std::process::id())?;

        // Measure actual report artifact hash on disk (empty string if missing/forbidden/empty).
        let report_artifact_sha256 = if guard_non_sealed_path(&input.report_artifact_path).is_ok()
            && !has_forbidden_data_path_pattern(&input.report_artifact_path)
        {
            match sha256_file(&input.report_artifact_path) {
                Ok((digest, len)) if len > 0 => {
                    let raw_text =
                        fs::read_to_string(&input.report_artifact_path).unwrap_or_default();
                    if check_no_bracketed_g6_token(&raw_text, "report_artifact").is_ok() {
                        digest
                    } else {
                        sealed_touches = sealed_touches.saturating_add(1);
                        String::new()
                    }
                }
                _ => String::new(),
            }
        } else {
            sealed_touches = sealed_touches.saturating_add(1);
            String::new()
        };

        let snapshot = RuntimeIntegritySnapshot {
            trading_days_evaluated: input.trading_days_evaluated,
            nav_conservation_ok,
            max_daily_nav_conservation_error: nav_err,
            nav_tolerance: nav_tol,
            admm_residual_ok,
            admm_max_residual,
            admm_tolerance,
            date_ceiling_ok,
            max_date_observed_utc: format_utc_rfc3339(effective_max_date_observed_utc),
            scope_max_date_utc: format_utc_rfc3339(input.scope_max_date_utc),
            sealed_or_holdout_paths_touched: sealed_touches,
            opened_file_count: path_auditor.opened_files().len(),
            auditor_history_entry_sha256: path_auditor
                .bound_history_entry_sha256()
                .map(str::to_owned),
            active_child_processes: host_sample.active_child_processes,
            free_virt_bytes: host_sample.free_virt_bytes,
            probe_kind,
            i128_overflow_count: accumulator.overflow_count(),
            report_artifact_sha256,
            measured_utc: format_utc_rfc3339(input.measured_utc),
        };
        let proof_sha256 = canonical_sha256(&snapshot)?;
        Ok(MeasuredRuntimeProof {
            program_id: input.program_id.clone(),
            panel_id: input.panel_id.clone(),
            attempt_id: input.attempt_id.clone(),
            snapshot,
            proof_sha256,
        })
    }
}
