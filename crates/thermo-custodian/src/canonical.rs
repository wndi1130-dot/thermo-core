use crate::error::CustodianError;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Compile-time and runtime pre-2026 ceiling (`G6_APPROVED = FALSE`).
pub const HARD_MAX_DATE_YYYYMMDD: u32 = 20251231;
pub const HARD_MAX_DATE_STR: &str = "2025-12-31";
pub const HARD_MAX_UTC_STR: &str = "2025-12-31T23:59:59Z";

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static PROCESS_BOOT_TOKEN: AtomicU64 = AtomicU64::new(0);

/// Compile-time bounded date ceiling (`MAX_YYYYMMDD <= 2025_12_31`, `G6_APPROVED = FALSE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardDateCeiling<const MAX_YYYYMMDD: u32> {
    _private: (),
}

impl<const MAX_YYYYMMDD: u32> HardDateCeiling<MAX_YYYYMMDD> {
    pub const MAX_DATE_YYYYMMDD: u32 = {
        assert!(
            MAX_YYYYMMDD <= HARD_MAX_DATE_YYYYMMDD,
            "HardDateCeiling cannot exceed 2025-12-31 while G6_APPROVED=FALSE"
        );
        assert!(
            MAX_YYYYMMDD >= 20100101,
            "HardDateCeiling cannot precede 2010-01-01"
        );
        MAX_YYYYMMDD
    };

    pub const fn new() -> Self {
        let _ = Self::MAX_DATE_YYYYMMDD;
        Self { _private: () }
    }

    pub fn validate_date(&self, date_str: &str, field: &str) -> Result<NaiveDate, CustodianError> {
        validate_date_ceiling(date_str, Self::MAX_DATE_YYYYMMDD, field)
    }

    pub fn validate_utc_dt(
        &self,
        dt: DateTime<Utc>,
        field: &str,
    ) -> Result<DateTime<Utc>, CustodianError> {
        validate_utc_datetime_ceiling(dt, Self::MAX_DATE_YYYYMMDD, field)
    }
}

impl<const MAX_YYYYMMDD: u32> Default for HardDateCeiling<MAX_YYYYMMDD> {
    fn default() -> Self {
        Self::new()
    }
}

pub type Pre2026Ceiling = HardDateCeiling<HARD_MAX_DATE_YYYYMMDD>;

/// Injectable UTC clock trait (`rust-code-standard.md` §1 ①).
pub trait Clock: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Real UTC system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Deterministic fake clock for boundary and lifecycle testing.
#[derive(Debug, Clone)]
pub struct FakeClock {
    current: Arc<Mutex<DateTime<Utc>>>,
}

impl FakeClock {
    pub fn from_rfc3339(ts: &str) -> Result<Self, CustodianError> {
        let dt = DateTime::parse_from_rfc3339(ts)
            .map_err(|e| CustodianError::ContractValidation {
                field: "fake_clock".to_owned(),
                detail: format!("invalid RFC3339 timestamp '{ts}': {e}"),
            })?
            .with_timezone(&Utc);
        Ok(Self {
            current: Arc::new(Mutex::new(dt)),
        })
    }

    pub fn advance_seconds(&self, seconds: i64) -> Result<(), CustodianError> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| CustodianError::LockOwnershipConflict {
                path: "fake_clock".to_owned(),
                detail: "fake clock mutex poisoned".to_owned(),
            })?;
        *guard += chrono::Duration::seconds(seconds);
        Ok(())
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> DateTime<Utc> {
        match self.current.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

/// Format a UTC timestamp as strict RFC3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Verified process identity combining PID, start token, and command tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub process_start_ticks_or_token: u64,
    pub cmd_tag: String,
}

impl ProcessIdentity {
    pub fn current(cmd_tag: impl Into<String>) -> Self {
        Self {
            pid: std::process::id(),
            process_start_ticks_or_token: current_process_boot_token(),
            cmd_tag: cmd_tag.into(),
        }
    }

    pub fn validate(&self, field: &str) -> Result<(), CustodianError> {
        if self.pid == 0 {
            return Err(CustodianError::ContractValidation {
                field: field.to_owned(),
                detail: "process PID must be non-zero".to_owned(),
            });
        }
        if self.process_start_ticks_or_token == 0 {
            return Err(CustodianError::ContractValidation {
                field: field.to_owned(),
                detail: "process start ticks/token must be non-zero".to_owned(),
            });
        }
        if self.cmd_tag.trim().is_empty() {
            return Err(CustodianError::ContractValidation {
                field: field.to_owned(),
                detail: "process cmd_tag must be non-empty".to_owned(),
            });
        }
        Ok(())
    }
}

fn current_process_boot_token() -> u64 {
    let existing = PROCESS_BOOT_TOKEN.load(Ordering::Relaxed);
    if existing != 0 {
        return existing;
    }
    let nanos = Utc::now()
        .timestamp_nanos_opt()
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(1);
    let candidate = nanos ^ (u64::from(std::process::id()) << 32) ^ 0x517C_C1B7_2722_0A95;
    let non_zero = if candidate == 0 { 1 } else { candidate };
    match PROCESS_BOOT_TOKEN.compare_exchange(0, non_zero, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => non_zero,
        Err(actual) => actual,
    }
}

/// Injectable process liveness verifier (`PID + start_token + cmd_tag`, never raw PID alone).
pub trait ProcessInspector: Send + Sync {
    fn is_verified_alive(&self, id: &ProcessIdentity) -> bool;
}

/// Local process inspector confirming only exact identity match with the current process.
#[derive(Debug, Clone)]
pub struct LocalProcessInspector {
    self_identity: ProcessIdentity,
}

impl LocalProcessInspector {
    pub fn new(cmd_tag: impl Into<String>) -> Self {
        Self {
            self_identity: ProcessIdentity::current(cmd_tag),
        }
    }

    pub fn self_identity(&self) -> &ProcessIdentity {
        &self.self_identity
    }
}

impl ProcessInspector for LocalProcessInspector {
    fn is_verified_alive(&self, id: &ProcessIdentity) -> bool {
        *id == self.self_identity
    }
}

/// Production Windows process inspector verifying live process PID + command line via CIM.
#[derive(Debug, Clone)]
pub struct WindowsProcessInspector {
    self_identity: ProcessIdentity,
    timeout: Duration,
}

impl WindowsProcessInspector {
    pub fn new(cmd_tag: impl Into<String>) -> Self {
        Self {
            self_identity: ProcessIdentity::current(cmd_tag),
            timeout: Duration::from_secs(60),
        }
    }
}

impl ProcessInspector for WindowsProcessInspector {
    fn is_verified_alive(&self, id: &ProcessIdentity) -> bool {
        if *id == self.self_identity {
            return true;
        }
        if id.pid == 0 || id.cmd_tag.trim().is_empty() {
            return false;
        }
        let script = format!(
            "$ErrorActionPreference='Stop'; $p = Get-CimInstance Win32_Process -Filter \"ProcessId = {}\"; if ($null -eq $p) {{ 'DEAD' }} else {{ [string]$p.CommandLine + '|' + [string]$p.Name }}",
            id.pid
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        match run_command_with_timeout(cmd, self.timeout) {
            Ok(out) if out.exit_code == Some(0) => {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if text.is_empty() || text == "DEAD" {
                    false
                } else {
                    text.to_ascii_lowercase()
                        .contains(&id.cmd_tag.to_ascii_lowercase())
                }
            }
            _ => false,
        }
    }
}

/// Captured output of a bounded-timeout subprocess execution.
#[derive(Debug, Clone)]
pub struct BoundedCommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Run an external command with piped I/O, bounded wall-clock timeout, and guaranteed
/// kill+reap on timeout so zero orphan helper processes remain (`rust-code-standard.md` §1 ②③).
pub fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<BoundedCommandOutput, CustodianError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| CustodianError::HostProbeFailed {
        detail: format!("failed to spawn command: {e}"),
    })?;

    let stdout_handle = child.stdout.take().map(|mut reader| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut reader| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            buf
        })
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(CustodianError::HostProbeFailed {
                        detail: format!(
                            "subprocess timed out after {}ms (killed and reaped)",
                            timeout.as_millis()
                        ),
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CustodianError::HostProbeFailed {
                    detail: format!("try_wait failed: {e}"),
                });
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(BoundedCommandOutput {
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

/// Compute lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Validate strict 64-character lowercase hexadecimal SHA-256 string.
pub fn validate_sha256_hex(digest: &str, field: &str) -> Result<(), CustodianError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CustodianError::InvalidSha256 {
            field: field.to_owned(),
            value: digest.to_owned(),
        });
    }
    hex::decode(digest).map_err(|_| CustodianError::InvalidSha256 {
        field: field.to_owned(),
        value: digest.to_owned(),
    })?;
    Ok(())
}

/// Check if a path contains `sealed`, `holdout`, or `2026` (case-insensitive).
pub fn has_forbidden_data_path_pattern(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_ascii_lowercase();
    normalized.contains("sealed") || normalized.contains("holdout") || normalized.contains("2026")
}

/// Check if an operational path contains `sealed` or `holdout` (case-insensitive).
pub fn has_sealed_or_holdout_substring(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_ascii_lowercase();
    normalized.contains("sealed") || normalized.contains("holdout")
}

/// Firewall for operational custodian paths: rejects `sealed` / `holdout` in raw path,
/// symlink targets, or canonicalized existing ancestors BEFORE any file open.
pub fn guard_non_sealed_path(path: &Path) -> Result<(), CustodianError> {
    if has_sealed_or_holdout_substring(path) {
        return Err(CustodianError::SealedPathBlocked {
            path: path.display().to_string(),
            detail: "path violates G6_APPROVED=FALSE sealed/holdout barrier".to_owned(),
        });
    }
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
                        if has_sealed_or_holdout_substring(&target) {
                            return Err(CustodianError::SealedPathBlocked {
                                path: path.display().to_string(),
                                detail: format!(
                                    "symlink target '{}' violates G6_APPROVED=FALSE barrier",
                                    target.display()
                                ),
                            });
                        }
                    }
                    Err(_) => {
                        return Err(CustodianError::SealedPathBlocked {
                            path: path.display().to_string(),
                            detail: "unreadable symlink blocked by G6_APPROVED=FALSE barrier"
                                .to_owned(),
                        });
                    }
                }
            }
        }
        cursor = cur.parent();
    }
    if let Some(existing) = deepest_existing
        && let Ok(canon) = fs::canonicalize(existing)
        && has_sealed_or_holdout_substring(&canon)
    {
        return Err(CustodianError::SealedPathBlocked {
            path: path.display().to_string(),
            detail: format!(
                "resolved path '{}' violates G6_APPROVED=FALSE barrier",
                canon.display()
            ),
        });
    }
    Ok(())
}

/// Firewall: reject any bracketed G6 approval token in text payloads (`X-02`).
pub fn check_no_bracketed_g6_token(text: &str, context: &str) -> Result<(), CustodianError> {
    let forbidden_token = ["[", "G6", "_APPROVED", "]"].concat();
    if text.to_ascii_uppercase().contains(&forbidden_token) {
        return Err(CustodianError::SealedPathBlocked {
            path: context.to_owned(),
            detail: format!("forbidden bracketed G6 token detected in {context}"),
        });
    }
    Ok(())
}

/// Hash a file on disk after passing the operational sealed/holdout path firewall.
pub fn sha256_file(path: &Path) -> Result<(String, u64), CustodianError> {
    guard_non_sealed_path(path)?;
    let bytes = fs::read(path).map_err(|e| CustodianError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let len = u64::try_from(bytes.len()).map_err(|_| CustodianError::Io {
        path: path.display().to_string(),
        message: "file byte length overflow".to_owned(),
    })?;
    Ok((sha256_hex(&bytes), len))
}

/// Convert `NaiveDate` to `YYYYMMDD` integer.
pub fn date_to_yyyymmdd(date: NaiveDate) -> Result<u32, CustodianError> {
    let year = u32::try_from(date.year()).map_err(|_| CustodianError::DateCeilingViolation {
        field: "date".to_owned(),
        detail: format!("negative year in date {date}"),
    })?;
    if !(1900..=2099).contains(&year) {
        return Err(CustodianError::DateCeilingViolation {
            field: "date".to_owned(),
            detail: format!("date {date} outside valid bounds"),
        });
    }
    Ok(year * 10_000 + date.month() * 100 + date.day())
}

/// Validate `YYYY-MM-DD` date against `max_date_yyyymmdd <= 2025-12-31`.
pub fn validate_date_ceiling(
    date_str: &str,
    max_date_yyyymmdd: u32,
    field: &str,
) -> Result<NaiveDate, CustodianError> {
    if max_date_yyyymmdd > HARD_MAX_DATE_YYYYMMDD {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!(
                "requested ceiling {max_date_yyyymmdd} exceeds hard max {HARD_MAX_DATE_YYYYMMDD}"
            ),
        });
    }
    let parsed = NaiveDate::parse_from_str(date_str, "%Y-%m-%d").map_err(|e| {
        CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("invalid YYYY-MM-DD date '{date_str}': {e}"),
        }
    })?;
    let code = date_to_yyyymmdd(parsed)?;
    if code >= 20260101 {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("date '{date_str}' reaches forbidden 2026+ sealed range"),
        });
    }
    if code > max_date_yyyymmdd {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("date '{date_str}' exceeds active ceiling {max_date_yyyymmdd}"),
        });
    }
    Ok(parsed)
}

/// Validate a `DateTime<Utc>` against `max_date_yyyymmdd <= 2025-12-31` (`2025-12-31T23:59:59Z`).
pub fn validate_utc_datetime_ceiling(
    dt: DateTime<Utc>,
    max_date_yyyymmdd: u32,
    field: &str,
) -> Result<DateTime<Utc>, CustodianError> {
    if max_date_yyyymmdd > HARD_MAX_DATE_YYYYMMDD {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!(
                "ceiling {max_date_yyyymmdd} exceeds hard max {HARD_MAX_DATE_YYYYMMDD}"
            ),
        });
    }
    let code = date_to_yyyymmdd(dt.date_naive())?;
    if code >= 20260101 {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!(
                "timestamp '{}' reaches forbidden 2026+ sealed range",
                format_utc_rfc3339(dt)
            ),
        });
    }
    if code > max_date_yyyymmdd {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!(
                "timestamp '{}' exceeds active ceiling {max_date_yyyymmdd}",
                format_utc_rfc3339(dt)
            ),
        });
    }
    Ok(dt)
}

/// Parse strict RFC3339 UTC timestamp and enforce `<= max_date_yyyymmdd 23:59:59Z` and `< 2026-01-01`.
pub fn validate_utc_rfc3339_ceiling(
    ts: &str,
    max_date_yyyymmdd: u32,
    field: &str,
) -> Result<DateTime<Utc>, CustodianError> {
    if !ts.ends_with('Z') && !ts.ends_with("+00:00") {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("timestamp '{ts}' must be explicit UTC ('Z' or '+00:00')"),
        });
    }
    let parsed =
        DateTime::parse_from_rfc3339(ts).map_err(|e| CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("invalid RFC3339 UTC timestamp '{ts}': {e}"),
        })?;
    if parsed.offset().local_minus_utc() != 0 {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: format!("timestamp '{ts}' has non-zero UTC offset"),
        });
    }
    validate_utc_datetime_ceiling(parsed.with_timezone(&Utc), max_date_yyyymmdd, field)
}

/// Date bounds derived directly by scanning raw UTF-8/CSV/JSON return file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFileDateBounds {
    pub min_date: NaiveDate,
    pub max_date: NaiveDate,
    pub max_timestamp_utc: DateTime<Utc>,
    pub date_token_count: usize,
}

fn parse_ascii_u32(slice: &[u8]) -> Option<u32> {
    let mut acc = 0_u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn is_rfc3339_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'"' | b'\'' | b',' | b' ' | b'\t' | b'\n' | b'\r' | b'}' | b']' | b')' | b';'
    )
}

/// Scan raw return file bytes directly for all `YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY\/MM\/DD`,
/// optional RFC3339 timestamps, and standalone 8-digit compact `YYYYMMDD` tokens, deriving the
/// true observed date bounds while failing closed with `DateCeilingViolation` on ANY `2026+`
/// date-shaped token (including malformed future dates like `2026-13-45`, `2100-01-01`, glued
/// tokens like `2025-12-312026-01-02`, and compact `YYYYMMDD` in `2026..=2099`), any date
/// exceeding `scope_max_utc`, non-UTF-8 content, bracketed G6 tokens, or zero observed pre-2026
/// date tokens.
pub fn scan_bytes_for_date_bounds(
    bytes: &[u8],
    scope_max_utc: DateTime<Utc>,
    field: &str,
) -> Result<ScannedFileDateBounds, CustodianError> {
    let scope_max = validate_utc_datetime_ceiling(scope_max_utc, HARD_MAX_DATE_YYYYMMDD, field)?;
    let scope_max_yyyymmdd = date_to_yyyymmdd(scope_max.date_naive())?;

    let text = std::str::from_utf8(bytes).map_err(|e| CustodianError::DateCeilingViolation {
        field: field.to_owned(),
        detail: format!("return file is not valid UTF-8 for date-bound inspection: {e}"),
    })?;
    check_no_bracketed_g6_token(text, field)?;

    let raw = text.as_bytes();
    let len = raw.len();
    let mut i = 0_usize;
    let mut min_date: Option<NaiveDate> = None;
    let mut max_date: Option<NaiveDate> = None;
    let mut max_timestamp_utc: Option<DateTime<Utc>> = None;
    let mut date_token_count = 0_usize;

    while i < len {
        // Check delimited date shapes: `YYYY-MM-DD`, `YYYY/MM/DD` (10 bytes) or JSON-escaped `YYYY\/MM\/DD` (12 bytes).
        let delimited_match: Option<(usize, bool, u32, u32, u32)> = if i + 10 <= len
            && (raw[i + 4] == b'-' || raw[i + 4] == b'/')
            && raw[i + 7] == raw[i + 4]
            && raw[i..i + 4].iter().all(u8::is_ascii_digit)
            && raw[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && raw[i + 8..i + 10].iter().all(u8::is_ascii_digit)
        {
            match (
                parse_ascii_u32(&raw[i..i + 4]),
                parse_ascii_u32(&raw[i + 5..i + 7]),
                parse_ascii_u32(&raw[i + 8..i + 10]),
            ) {
                (Some(y), Some(m), Some(d)) => Some((10, raw[i + 4] == b'-', y, m, d)),
                _ => None,
            }
        } else if i + 12 <= len
            && raw[i + 4] == b'\\'
            && raw[i + 5] == b'/'
            && raw[i + 8] == b'\\'
            && raw[i + 9] == b'/'
            && raw[i..i + 4].iter().all(u8::is_ascii_digit)
            && raw[i + 6..i + 8].iter().all(u8::is_ascii_digit)
            && raw[i + 10..i + 12].iter().all(u8::is_ascii_digit)
        {
            match (
                parse_ascii_u32(&raw[i..i + 4]),
                parse_ascii_u32(&raw[i + 6..i + 8]),
                parse_ascii_u32(&raw[i + 10..i + 12]),
            ) {
                (Some(y), Some(m), Some(d)) => Some((12, false, y, m, d)),
                _ => None,
            }
        } else {
            None
        };

        if let Some((tok_len, is_hyphen_iso, year_u32, month, day)) = delimited_match {
            // Unconditional fail-closed guard on ANY 2026+ date-shaped token, including malformed
            // dates (`2026-13-45`, `2100-01-01`) and glued strings (`2025-12-312026-01-02`).
            if year_u32 >= 2026 {
                let raw_tok = String::from_utf8_lossy(&raw[i..i + tok_len]);
                return Err(CustodianError::DateCeilingViolation {
                    field: field.to_owned(),
                    detail: format!(
                        "return file bytes contain forbidden 2026+ date-shaped token '{raw_tok}'"
                    ),
                });
            }

            let left_ok = i == 0 || !raw[i - 1].is_ascii_digit();
            let right_ok = i + tok_len == len || !raw[i + tok_len].is_ascii_digit();

            if (1900..=2025).contains(&year_u32)
                && let Ok(year_i32) = i32::try_from(year_u32)
                && let Some(date) = NaiveDate::from_ymd_opt(year_i32, month, day)
            {
                let code = date_to_yyyymmdd(date)?;
                if code > scope_max_yyyymmdd {
                    return Err(CustodianError::DateCeilingViolation {
                        field: field.to_owned(),
                        detail: format!(
                            "return file bytes contain date '{date}' exceeding active panel ceiling {}",
                            scope_max.date_naive()
                        ),
                    });
                }

                if left_ok && right_ok {
                    let mut observed_dt = date
                        .and_hms_opt(0, 0, 0)
                        .map(|ndt| ndt.and_utc())
                        .ok_or_else(|| CustodianError::DateCeilingViolation {
                            field: field.to_owned(),
                            detail: format!("failed to construct UTC timestamp for date '{date}'"),
                        })?;
                    let mut advance = tok_len;

                    if is_hyphen_iso
                        && i + tok_len + 1 < len
                        && matches!(raw[i + tok_len], b'T' | b't')
                    {
                        let mut end = i + tok_len;
                        while end < len && !is_rfc3339_delimiter(raw[end]) {
                            end += 1;
                        }
                        if let Ok(ts_str) = std::str::from_utf8(&raw[i..end])
                            && let Ok(parsed_ts) = DateTime::parse_from_rfc3339(ts_str)
                        {
                            let dt_utc = parsed_ts.with_timezone(&Utc);
                            let _ = validate_utc_datetime_ceiling(
                                dt_utc,
                                HARD_MAX_DATE_YYYYMMDD,
                                field,
                            )?;
                            if dt_utc > scope_max {
                                return Err(CustodianError::DateCeilingViolation {
                                    field: field.to_owned(),
                                    detail: format!(
                                        "return file bytes contain timestamp '{}' exceeding active panel ceiling '{}'",
                                        format_utc_rfc3339(dt_utc),
                                        format_utc_rfc3339(scope_max)
                                    ),
                                });
                            }
                            observed_dt = dt_utc;
                            advance = end - i;
                        }
                    }

                    // Positive-offset timestamps (e.g. 2025-01-01T00:00:00+05:00 -> 2024-12-31T19:00:00Z)
                    // use `.min(date)` for min_date while keeping `.max(date)` conservatively for max_date.
                    let min_eff_date = observed_dt.date_naive().min(date);
                    let max_eff_date = observed_dt.date_naive().max(date);
                    min_date = Some(min_date.map_or(min_eff_date, |prev| prev.min(min_eff_date)));
                    max_date = Some(max_date.map_or(max_eff_date, |prev| prev.max(max_eff_date)));
                    max_timestamp_utc =
                        Some(max_timestamp_utc.map_or(observed_dt, |prev| prev.max(observed_dt)));
                    date_token_count = date_token_count.saturating_add(1);
                    i += advance;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // Reject standalone 8-digit compact `YYYYMMDD` bounded by non-digits where
        // `YYYY` is `2026..=2099`, `MM` is `01..=12`, and `DD` is `01..=31`.
        if i + 8 <= len
            && (i == 0 || !raw[i - 1].is_ascii_digit())
            && (i + 8 == len || !raw[i + 8].is_ascii_digit())
            && raw[i..i + 8].iter().all(u8::is_ascii_digit)
            && let (Some(year_u32), Some(month), Some(day)) = (
                parse_ascii_u32(&raw[i..i + 4]),
                parse_ascii_u32(&raw[i + 4..i + 6]),
                parse_ascii_u32(&raw[i + 6..i + 8]),
            )
            && (2026..=2099).contains(&year_u32)
            && (1..=12).contains(&month)
            && (1..=31).contains(&day)
        {
            let raw_tok = String::from_utf8_lossy(&raw[i..i + 8]);
            return Err(CustodianError::DateCeilingViolation {
                field: field.to_owned(),
                detail: format!(
                    "return file bytes contain forbidden compact 2026+ YYYYMMDD token '{raw_tok}'"
                ),
            });
        }

        i += 1;
    }

    match (min_date, max_date, max_timestamp_utc) {
        (Some(min_d), Some(max_d), Some(max_ts)) if date_token_count > 0 => {
            Ok(ScannedFileDateBounds {
                min_date: min_d,
                max_date: max_d,
                max_timestamp_utc: max_ts,
                date_token_count,
            })
        }
        _ => Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail:
                "return file bytes contain zero valid pre-2026 YYYY-MM-DD date tokens; refusing blind read"
                    .to_owned(),
        }),
    }
}

/// Date scanning policy for forward-return files.
///
/// - `StrictRawBytes`: default fail-closed raw UTF-8 byte scan (rejects any `2026+` token anywhere).
/// - `CsvObservationColumn`: validates observation date column strictly `< 2026-01-01` and
///   `<= scope_max_utc` while allowing `2026+` futures/options contract maturity dates ONLY inside
///   `allowed_maturity_columns` (and only when `maturity >= obs_date`), while still scanning all
///   non-maturity columns fail-closed for hidden `2026+` leaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DateScanPolicy {
    StrictRawBytes,
    CsvObservationColumn {
        date_column: usize,
        allowed_maturity_columns: Vec<usize>,
    },
}

/// Validate extracted UTC timestamps from a binary/compressed market data format (e.g., `.dbn`,
/// `.dbn.zst`, `.f32` panels) without requiring UTF-8 byte decoding, while still enforcing
/// `>= 1` timestamp, `<= scope_max_utc`, and `< 2026-01-01`.
pub fn validate_binary_extracted_timestamps(
    timestamps: &[DateTime<Utc>],
    scope_max_utc: DateTime<Utc>,
    field: &str,
) -> Result<ScannedFileDateBounds, CustodianError> {
    let scope_max = validate_utc_datetime_ceiling(scope_max_utc, HARD_MAX_DATE_YYYYMMDD, field)?;
    if timestamps.is_empty() {
        return Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: "binary extractor returned zero timestamps; refusing blind read".to_owned(),
        });
    }
    let mut min_date: Option<NaiveDate> = None;
    let mut max_date: Option<NaiveDate> = None;
    let mut max_ts: Option<DateTime<Utc>> = None;
    for &ts in timestamps {
        let checked = validate_utc_datetime_ceiling(ts, HARD_MAX_DATE_YYYYMMDD, field)?;
        if checked > scope_max {
            return Err(CustodianError::DateCeilingViolation {
                field: field.to_owned(),
                detail: format!(
                    "binary record timestamp '{}' exceeds active panel ceiling '{}'",
                    format_utc_rfc3339(checked),
                    format_utc_rfc3339(scope_max)
                ),
            });
        }
        let d = checked.date_naive();
        min_date = Some(min_date.map_or(d, |p| p.min(d)));
        max_date = Some(max_date.map_or(d, |p| p.max(d)));
        max_ts = Some(max_ts.map_or(checked, |p| p.max(checked)));
    }
    match (min_date, max_date, max_ts) {
        (Some(min_d), Some(max_d), Some(max_t)) => Ok(ScannedFileDateBounds {
            min_date: min_d,
            max_date: max_d,
            max_timestamp_utc: max_t,
            date_token_count: timestamps.len(),
        }),
        _ => Err(CustodianError::DateCeilingViolation {
            field: field.to_owned(),
            detail: "binary extractor produced no valid date bounds".to_owned(),
        }),
    }
}

/// Scan raw return file bytes according to a `DateScanPolicy`.
pub fn scan_bytes_with_policy(
    bytes: &[u8],
    scope_max_utc: DateTime<Utc>,
    policy: &DateScanPolicy,
    field: &str,
) -> Result<ScannedFileDateBounds, CustodianError> {
    match policy {
        DateScanPolicy::StrictRawBytes => scan_bytes_for_date_bounds(bytes, scope_max_utc, field),
        DateScanPolicy::CsvObservationColumn {
            date_column,
            allowed_maturity_columns,
        } => {
            let scope_max =
                validate_utc_datetime_ceiling(scope_max_utc, HARD_MAX_DATE_YYYYMMDD, field)?;
            let text =
                std::str::from_utf8(bytes).map_err(|e| CustodianError::DateCeilingViolation {
                    field: field.to_owned(),
                    detail: format!("CSV file is not valid UTF-8 for date-bound inspection: {e}"),
                })?;
            check_no_bracketed_g6_token(text, field)?;

            let mut min_date: Option<NaiveDate> = None;
            let mut max_date: Option<NaiveDate> = None;
            let mut max_ts: Option<DateTime<Utc>> = None;
            let mut count = 0_usize;

            for (row_idx, raw_line) in text.lines().enumerate() {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let cols: Vec<&str> = line.split(',').collect();
                let Some(obs_raw) = cols.get(*date_column).map(|s| s.trim()) else {
                    return Err(CustodianError::DateCeilingViolation {
                        field: field.to_owned(),
                        detail: format!(
                            "CSV row {} missing observation date column {}",
                            row_idx + 1,
                            date_column
                        ),
                    });
                };
                // Skip header row only if row 0 does not begin with a 4-digit year.
                if row_idx == 0
                    && !obs_raw
                        .as_bytes()
                        .get(0..4)
                        .is_some_and(|b| b.iter().all(u8::is_ascii_digit))
                {
                    continue;
                }
                // Observation date column MUST pass strict pre-2026 + scope_max_utc ceiling.
                let obs_bounds = scan_bytes_for_date_bounds(
                    obs_raw.as_bytes(),
                    scope_max,
                    &format!("{field}.row_{}.obs_date", row_idx + 1),
                )?;
                for (col_idx, col_val) in cols.iter().enumerate() {
                    if col_idx == *date_column {
                        continue;
                    }
                    let val = col_val.trim();
                    if allowed_maturity_columns.contains(&col_idx) {
                        // Maturity columns may carry 2026+ contract expiry dates ONLY if
                        // parseable as YYYY-MM-DD and >= row's observation date (or non-date text).
                        if val.len() == 10
                            && let Ok(exp_date) = NaiveDate::parse_from_str(val, "%Y-%m-%d")
                            && exp_date < obs_bounds.min_date
                        {
                            return Err(CustodianError::DateCeilingViolation {
                                field: field.to_owned(),
                                detail: format!(
                                    "CSV row {} maturity '{exp_date}' precedes observation date '{}'",
                                    row_idx + 1,
                                    obs_bounds.min_date
                                ),
                            });
                        }
                    } else if !val.is_empty() {
                        // Any non-maturity column still fails closed on hidden 2026+ date tokens.
                        let synthetic = format!("{obs_raw},{val}");
                        let _ = scan_bytes_for_date_bounds(
                            synthetic.as_bytes(),
                            scope_max,
                            &format!("{field}.row_{}.col_{col_idx}", row_idx + 1),
                        )?;
                    }
                }
                min_date =
                    Some(min_date.map_or(obs_bounds.min_date, |p| p.min(obs_bounds.min_date)));
                max_date =
                    Some(max_date.map_or(obs_bounds.max_date, |p| p.max(obs_bounds.max_date)));
                max_ts = Some(max_ts.map_or(obs_bounds.max_timestamp_utc, |p| {
                    p.max(obs_bounds.max_timestamp_utc)
                }));
                count = count.saturating_add(1);
            }

            match (min_date, max_date, max_ts) {
                (Some(min_d), Some(max_d), Some(max_t)) if count > 0 => Ok(ScannedFileDateBounds {
                    min_date: min_d,
                    max_date: max_d,
                    max_timestamp_utc: max_t,
                    date_token_count: count,
                }),
                _ => Err(CustodianError::DateCeilingViolation {
                    field: field.to_owned(),
                    detail:
                        "CSV contains zero valid pre-2026 observation rows; refusing blind read"
                            .to_owned(),
                }),
            }
        }
    }
}

/// Ensure a float is finite (`!NaN` and `!Inf`).
pub fn require_finite(value: f64, field: &str) -> Result<f64, CustodianError> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(CustodianError::NonFiniteValue {
            field: field.to_owned(),
            detail: format!("got {value}"),
        })
    }
}

/// Wrapper that rejects any non-finite `f32`/`f64` during `serde` serialization.
pub struct CheckedFinite<'a, T: ?Sized>(pub &'a T);

impl<T: Serialize + ?Sized> Serialize for CheckedFinite<'_, T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(FiniteSerializer(serializer))
    }
}

struct FiniteSerializer<S>(S);
struct FiniteCompound<C>(C);

macro_rules! forward_finite_scalars {
    ($($method:ident : $ty:ty),* $(,)?) => {$(
        fn $method(self, v: $ty) -> Result<Self::Ok, Self::Error> {
            self.0.$method(v)
        }
    )*};
}

impl<S: serde::Serializer> serde::Serializer for FiniteSerializer<S> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = FiniteCompound<S::SerializeSeq>;
    type SerializeTuple = FiniteCompound<S::SerializeTuple>;
    type SerializeTupleStruct = FiniteCompound<S::SerializeTupleStruct>;
    type SerializeTupleVariant = FiniteCompound<S::SerializeTupleVariant>;
    type SerializeMap = FiniteCompound<S::SerializeMap>;
    type SerializeStruct = FiniteCompound<S::SerializeStruct>;
    type SerializeStructVariant = FiniteCompound<S::SerializeStructVariant>;

    forward_finite_scalars!(
        serialize_bool: bool,
        serialize_i8: i8,
        serialize_i16: i16,
        serialize_i32: i32,
        serialize_i64: i64,
        serialize_i128: i128,
        serialize_u8: u8,
        serialize_u16: u16,
        serialize_u32: u32,
        serialize_u64: u64,
        serialize_u128: u128,
        serialize_char: char,
        serialize_str: &str,
        serialize_bytes: &[u8],
    );

    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        if v.is_finite() {
            self.0.serialize_f32(v)
        } else {
            Err(serde::ser::Error::custom(format!(
                "non-finite f32 rejected: {v}"
            )))
        }
    }

    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        if v.is_finite() {
            self.0.serialize_f64(v)
        } else {
            Err(serde::ser::Error::custom(format!(
                "non-finite f64 rejected: {v}"
            )))
        }
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_none()
    }

    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_some(&CheckedFinite(v))
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit()
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_struct(name)
    }

    fn serialize_unit_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_unit_variant(name, index, variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        v: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0.serialize_newtype_struct(name, &CheckedFinite(v))
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        v: &T,
    ) -> Result<Self::Ok, Self::Error> {
        self.0
            .serialize_newtype_variant(name, index, variant, &CheckedFinite(v))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        self.0.serialize_seq(len).map(FiniteCompound)
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.0.serialize_tuple(len).map(FiniteCompound)
    }

    fn serialize_tuple_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.0.serialize_tuple_struct(name, len).map(FiniteCompound)
    }

    fn serialize_tuple_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.0
            .serialize_tuple_variant(name, index, variant, len)
            .map(FiniteCompound)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        self.0.serialize_map(len).map(FiniteCompound)
    }

    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.0.serialize_struct(name, len).map(FiniteCompound)
    }

    fn serialize_struct_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.0
            .serialize_struct_variant(name, index, variant, len)
            .map(FiniteCompound)
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

macro_rules! impl_finite_seq {
    ($trait:ident, $method:ident) => {
        impl<C: serde::ser::$trait> serde::ser::$trait for FiniteCompound<C> {
            type Ok = C::Ok;
            type Error = C::Error;

            fn $method<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Self::Error> {
                self.0.$method(&CheckedFinite(v))
            }

            fn end(self) -> Result<Self::Ok, Self::Error> {
                self.0.end()
            }
        }
    };
}

impl_finite_seq!(SerializeSeq, serialize_element);
impl_finite_seq!(SerializeTuple, serialize_element);
impl_finite_seq!(SerializeTupleStruct, serialize_field);
impl_finite_seq!(SerializeTupleVariant, serialize_field);

macro_rules! impl_finite_struct {
    ($trait:ident) => {
        impl<C: serde::ser::$trait> serde::ser::$trait for FiniteCompound<C> {
            type Ok = C::Ok;
            type Error = C::Error;

            fn serialize_field<T: Serialize + ?Sized>(
                &mut self,
                key: &'static str,
                v: &T,
            ) -> Result<(), Self::Error> {
                self.0.serialize_field(key, &CheckedFinite(v))
            }

            fn skip_field(&mut self, key: &'static str) -> Result<(), Self::Error> {
                self.0.skip_field(key)
            }

            fn end(self) -> Result<Self::Ok, Self::Error> {
                self.0.end()
            }
        }
    };
}

impl_finite_struct!(SerializeStruct);
impl_finite_struct!(SerializeStructVariant);

impl<C: serde::ser::SerializeMap> serde::ser::SerializeMap for FiniteCompound<C> {
    type Ok = C::Ok;
    type Error = C::Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.0.serialize_key(&CheckedFinite(key))
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Self::Error> {
        self.0.serialize_value(&CheckedFinite(v))
    }

    fn serialize_entry<K: Serialize + ?Sized, V: Serialize + ?Sized>(
        &mut self,
        key: &K,
        v: &V,
    ) -> Result<(), Self::Error> {
        self.0
            .serialize_entry(&CheckedFinite(key), &CheckedFinite(v))
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.0.end()
    }
}

/// Recursively sort JSON object keys lexicographically for deterministic hashing.
pub fn canonicalize_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k, v);
            }
            Value::Object(sorted)
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

/// Serialize `value` to canonical compact JSON bytes (sorted keys, rejecting `NaN`/`Inf`).
pub fn to_canonical_json_bytes<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, CustodianError> {
    let val = serde_json::to_value(CheckedFinite(value)).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("non-finite") {
            CustodianError::NonFiniteValue {
                field: "json_payload".to_owned(),
                detail: msg,
            }
        } else {
            CustodianError::Json(msg)
        }
    })?;
    let canonical = canonicalize_json_value(val);
    serde_json::to_vec(&canonical).map_err(|e| CustodianError::Json(e.to_string()))
}

/// Serialize `value` to canonical pretty-printed JSON bytes with trailing newline.
pub fn to_pretty_canonical_json_bytes<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, CustodianError> {
    let val = serde_json::to_value(CheckedFinite(value)).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("non-finite") {
            CustodianError::NonFiniteValue {
                field: "json_payload".to_owned(),
                detail: msg,
            }
        } else {
            CustodianError::Json(msg)
        }
    })?;
    let canonical = canonicalize_json_value(val);
    let mut bytes =
        serde_json::to_vec_pretty(&canonical).map_err(|e| CustodianError::Json(e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Compute canonical SHA-256 of any `Serialize` value.
pub fn canonical_sha256<T: Serialize + ?Sized>(value: &T) -> Result<String, CustodianError> {
    let bytes = to_canonical_json_bytes(value)?;
    Ok(sha256_hex(&bytes))
}

struct RemoveOnDrop(Option<PathBuf>);

impl RemoveOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Compute a sibling sidecar path (`<file_name><suffix>`).
pub fn sidecar_path(path: &Path, suffix: &str) -> Result<PathBuf, CustodianError> {
    let mut name = path
        .file_name()
        .ok_or_else(|| CustodianError::Io {
            path: path.display().to_string(),
            message: "target path has no file name".to_owned(),
        })?
        .to_os_string();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

/// Atomically persist bytes via sibling temp file + `sync_all()` + `fs::rename`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), CustodianError> {
    guard_non_sealed_path(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| CustodianError::Io {
            path: parent.display().to_string(),
            message: format!("create parent directory: {e}"),
        })?;
    }
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_suffix = format!(".tmp.{}.{counter}", std::process::id());
    let tmp_path = sidecar_path(path, &tmp_suffix)?;
    guard_non_sealed_path(&tmp_path)?;

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| CustodianError::Io {
            path: tmp_path.display().to_string(),
            message: format!("create temp file: {e}"),
        })?;
    let mut guard = RemoveOnDrop(Some(tmp_path.clone()));
    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    write_res.map_err(|e| CustodianError::Io {
        path: tmp_path.display().to_string(),
        message: format!("write and sync temp file: {e}"),
    })?;

    fs::rename(&tmp_path, path).map_err(|e| CustodianError::Io {
        path: path.display().to_string(),
        message: format!("atomic rename failed: {e}"),
    })?;
    guard.disarm();
    Ok(())
}

/// Atomically persist canonical pretty-printed JSON and return its byte SHA-256.
pub fn atomic_write_json<T: Serialize + ?Sized>(
    path: &Path,
    value: &T,
) -> Result<String, CustodianError> {
    let bytes = to_pretty_canonical_json_bytes(value)?;
    atomic_write_bytes(path, &bytes)?;
    Ok(sha256_hex(&bytes))
}

/// Durable lease sidecar metadata identifying lock ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockLeaseMetadata {
    pub owner: ProcessIdentity,
    pub acquired_utc: String,
    pub lease_expires_utc: String,
    pub fence_epoch: u64,
}

/// Exclusive OS kernel lock + PID+start-token+cmd-tag lease metadata guard.
pub struct CustodianLockGuard {
    lock_file: File,
    lease_meta_path: PathBuf,
    owner: ProcessIdentity,
    fence_epoch: u64,
}

impl CustodianLockGuard {
    pub fn acquire(
        target_path: &Path,
        owner: &ProcessIdentity,
        now_utc: DateTime<Utc>,
        inspector: &dyn ProcessInspector,
        timeout: Duration,
        lease_ttl_secs: i64,
    ) -> Result<Self, CustodianError> {
        guard_non_sealed_path(target_path)?;
        owner.validate("lock_owner")?;
        if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| CustodianError::Io {
                path: parent.display().to_string(),
                message: format!("create lock parent dir: {e}"),
            })?;
        }
        let lock_path = sidecar_path(target_path, ".lock")?;
        let lease_meta_path = sidecar_path(target_path, ".lease.json")?;

        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| CustodianError::Io {
                path: lock_path.display().to_string(),
                message: format!("open lock file: {e}"),
            })?;

        let start = Instant::now();
        loop {
            match lock_file.try_lock() {
                Ok(()) => break,
                Err(_) if start.elapsed() < timeout => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(CustodianError::LockOwnershipConflict {
                        path: lock_path.display().to_string(),
                        detail: format!(
                            "exclusive OS lock contention timed out after {}ms (not assuming holder dead): {e}",
                            timeout.as_millis()
                        ),
                    });
                }
            }
        }

        let mut next_epoch = 1_u64;
        if lease_meta_path.exists() {
            let raw = fs::read(&lease_meta_path).map_err(|e| {
                let _ = lock_file.unlock();
                CustodianError::Io {
                    path: lease_meta_path.display().to_string(),
                    message: format!("read lease metadata: {e}"),
                }
            })?;
            let prev: LockLeaseMetadata = serde_json::from_slice(&raw).map_err(|e| {
                let _ = lock_file.unlock();
                CustodianError::LockOwnershipConflict {
                    path: lease_meta_path.display().to_string(),
                    detail: format!(
                        "corrupt lease metadata sidecar (fail-closed; refusing fence_epoch reset): {e}"
                    ),
                }
            })?;
            let expires = DateTime::parse_from_rfc3339(&prev.lease_expires_utc)
                .map_err(|e| {
                    let _ = lock_file.unlock();
                    CustodianError::LockOwnershipConflict {
                        path: lease_meta_path.display().to_string(),
                        detail: format!(
                            "corrupt lease_expires_utc '{}' (fail-closed): {e}",
                            prev.lease_expires_utc
                        ),
                    }
                })?
                .with_timezone(&Utc);
            let expired = expires <= now_utc;
            if prev.owner != *owner && !expired && inspector.is_verified_alive(&prev.owner) {
                let _ = lock_file.unlock();
                return Err(CustodianError::LockOwnershipConflict {
                    path: lease_meta_path.display().to_string(),
                    detail: format!(
                        "active lease still owned by verified alive pid={} tag='{}' until {}",
                        prev.owner.pid, prev.owner.cmd_tag, prev.lease_expires_utc
                    ),
                });
            }
            next_epoch = prev.fence_epoch.saturating_add(1);
        }

        let lease = LockLeaseMetadata {
            owner: owner.clone(),
            acquired_utc: format_utc_rfc3339(now_utc),
            lease_expires_utc: format_utc_rfc3339(
                now_utc + chrono::Duration::seconds(lease_ttl_secs.max(1)),
            ),
            fence_epoch: next_epoch,
        };
        if let Err(err) = atomic_write_json(&lease_meta_path, &lease) {
            let _ = lock_file.unlock();
            return Err(err);
        }

        Ok(Self {
            lock_file,
            lease_meta_path,
            owner: owner.clone(),
            fence_epoch: next_epoch,
        })
    }

    pub fn fence_epoch(&self) -> u64 {
        self.fence_epoch
    }
}

impl Drop for CustodianLockGuard {
    fn drop(&mut self) {
        if let Ok(raw) = fs::read(&self.lease_meta_path)
            && let Ok(meta) = serde_json::from_slice::<LockLeaseMetadata>(&raw)
            && meta.owner == self.owner
            && meta.fence_epoch == self.fence_epoch
        {
            let _ = fs::remove_file(&self.lease_meta_path);
        }
        let _ = self.lock_file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_date_ceiling_allows_2025_12_31_and_rejects_2026_01_01() {
        let ceiling = Pre2026Ceiling::new();
        assert!(ceiling.validate_date("2025-12-31", "end").is_ok());
        assert!(matches!(
            ceiling.validate_date("2026-01-01", "end"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));
        assert!(
            validate_utc_rfc3339_ceiling("2025-12-31T23:59:59Z", HARD_MAX_DATE_YYYYMMDD, "ts")
                .is_ok()
        );
        assert!(matches!(
            validate_utc_rfc3339_ceiling("2026-01-01T00:00:00Z", HARD_MAX_DATE_YYYYMMDD, "ts"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));
    }

    #[test]
    fn checked_finite_rejects_nan_and_infinity() {
        let nan_val = f64::NAN;
        let inf_val = f64::INFINITY;
        assert!(matches!(
            to_canonical_json_bytes(&nan_val),
            Err(CustodianError::NonFiniteValue { .. })
        ));
        assert!(matches!(
            to_canonical_json_bytes(&inf_val),
            Err(CustodianError::NonFiniteValue { .. })
        ));
        assert!(to_canonical_json_bytes(&42.5_f64).is_ok());
    }

    #[test]
    fn fake_clock_advances_deterministically() -> Result<(), CustodianError> {
        let clk = FakeClock::from_rfc3339("2025-12-31T23:59:50Z")?;
        assert_eq!(format_utc_rfc3339(clk.now_utc()), "2025-12-31T23:59:50Z");
        clk.advance_seconds(9)?;
        assert_eq!(format_utc_rfc3339(clk.now_utc()), "2025-12-31T23:59:59Z");
        Ok(())
    }

    #[test]
    fn dynamic_g6_token_guard_blocks_token() {
        let forbidden = ["[", "G6", "_APPROVED", "]"].concat();
        assert!(check_no_bracketed_g6_token("clean summary text", "summary").is_ok());
        assert!(matches!(
            check_no_bracketed_g6_token(&format!("attempt {forbidden}"), "summary"),
            Err(CustodianError::SealedPathBlocked { .. })
        ));
    }

    #[test]
    fn scan_bytes_for_date_bounds_derives_true_bounds_and_rejects_2026_and_dateless()
    -> Result<(), CustodianError> {
        let scope_2025 =
            validate_utc_rfc3339_ceiling("2025-12-31T23:59:59Z", HARD_MAX_DATE_YYYYMMDD, "scope")?;
        let scope_2021 =
            validate_utc_rfc3339_ceiling("2021-12-31T23:59:59Z", HARD_MAX_DATE_YYYYMMDD, "scope")?;

        let clean_csv = b"date,root,ret\n2010-06-09,CL,0.01\n2021-12-31,GC,-0.02\n";
        let bounds = scan_bytes_for_date_bounds(clean_csv, scope_2021, "csv")?;
        assert_eq!(bounds.min_date.to_string(), "2010-06-09");
        assert_eq!(bounds.max_date.to_string(), "2021-12-31");
        assert_eq!(bounds.date_token_count, 2);

        let leak_2026 = b"date,root,ret\n2025-12-31,CL,0.01\n2026-01-02,CL,0.02\n";
        assert!(matches!(
            scan_bytes_for_date_bounds(leak_2026, scope_2025, "leak"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));

        let tz_rollover_2026 = br#"{"ts":"2025-12-31T20:00:00-05:00","ret":0.01}"#;
        assert!(matches!(
            scan_bytes_for_date_bounds(tz_rollover_2026, scope_2025, "tz"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));

        let exceeds_k2 = b"date,ret\n2021-12-31,0.01\n2022-01-03,0.02\n";
        assert!(matches!(
            scan_bytes_for_date_bounds(exceeds_k2, scope_2021, "k2"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));

        let no_dates = b"col_a,col_b\n12345,67890\n";
        assert!(matches!(
            scan_bytes_for_date_bounds(no_dates, scope_2025, "nodate"),
            Err(CustodianError::DateCeilingViolation { .. })
        ));

        // Hardened hidden/malformed/glued/slash/compact 2026+ date patterns.
        let hidden_2026_cases: &[&[u8]] = &[
            b"date\n2025-12-31\n2026/01/02\n",
            br#"{"d":"2025-12-31","next":"2026\/01\/02"}"#,
            b"date\n2025-12-31\n2026-13-45\n",
            b"date\n2025-12-31\n2100-01-01\n",
            b"date\n2025-12-312026-01-02\n",
            b"date,compact\n2025-12-31,20260102\n",
            b"date,compact\n2025-12-31,20991231\n",
        ];
        for sample in hidden_2026_cases {
            assert!(
                matches!(
                    scan_bytes_for_date_bounds(sample, scope_2025, "hidden_2026"),
                    Err(CustodianError::DateCeilingViolation { .. })
                ),
                "expected DateCeilingViolation for {:?}",
                String::from_utf8_lossy(sample)
            );
        }

        // Positive-offset timestamp: 2025-01-01T00:00:00+05:00 == 2024-12-31T19:00:00Z.
        let pos_offset = br#"{"ts":"2025-01-01T00:00:00+05:00","ret":0.01}"#;
        let pos_bounds = scan_bytes_for_date_bounds(pos_offset, scope_2025, "pos_offset")?;
        assert_eq!(pos_bounds.min_date.to_string(), "2024-12-31");
        assert_eq!(pos_bounds.max_date.to_string(), "2025-01-01");
        Ok(())
    }
}
