use crate::canonical::{
    atomic_write_json, canonical_sha256, format_utc_rfc3339, guard_non_sealed_path,
    has_forbidden_data_path_pattern, run_command_with_timeout, sha256_file, sha256_hex,
    validate_sha256_hex,
};
use crate::error::CustodianError;
use crate::history::attempt_history_anchor_path;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const INCIDENT_MANIFEST_SCHEMA_VERSION: &str = "thermo-world.v7.incident-manifest.v1";

/// Deterministic fallback string when `workspace_root` has no committed Git HEAD.
pub const GIT_HEAD_UNBORN_OR_UNAVAILABLE: &str = "UNBORN_OR_UNAVAILABLE";

/// Category of fail-closed incident archived under Repair #5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncidentKind {
    PreCustodianAbort,
    AbortedForensicHold,
}

/// Deterministic file digest entry recorded inside an `IncidentManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileHashRecord {
    pub relative_or_label: String,
    pub sha256: String,
    pub byte_len: u64,
}

/// Automatic forensic manifest written and fsynced on every `AbortedForensicHold` or
/// `PreCustodianAbort` (`Repair #5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentManifest {
    pub schema_version: String,
    pub incident_id: String,
    pub incident_kind: IncidentKind,
    pub created_utc: String,
    pub program_id: String,
    pub panel_id: String,
    pub attempt_id: String,
    pub reason: String,
    pub workspace_root: String,
    pub git_head: String,
    pub current_exe_path: String,
    pub current_exe_sha256: String,
    pub current_exe_byte_len: u64,
    pub source_files: Vec<FileHashRecord>,
    pub source_tree_merkle_sha256: String,
    pub skipped_forbidden_paths: Vec<String>,
    pub ledger_files: Vec<FileHashRecord>,
    pub manifest_sha256: String,
}

impl IncidentManifest {
    pub fn compute_manifest_sha256(&self) -> Result<String, CustodianError> {
        let mut clone = self.clone();
        clone.manifest_sha256 = String::new();
        canonical_sha256(&clone)
    }

    pub fn verify_integrity(&self) -> Result<(), CustodianError> {
        if self.schema_version != INCIDENT_MANIFEST_SCHEMA_VERSION {
            return Err(CustodianError::ContractValidation {
                field: "incident_manifest.schema_version".to_owned(),
                detail: format!("unexpected schema '{}'", self.schema_version),
            });
        }
        validate_sha256_hex(&self.manifest_sha256, "incident_manifest.manifest_sha256")?;
        validate_sha256_hex(
            &self.current_exe_sha256,
            "incident_manifest.current_exe_sha256",
        )?;
        validate_sha256_hex(
            &self.source_tree_merkle_sha256,
            "incident_manifest.source_tree_merkle_sha256",
        )?;
        let actual = self.compute_manifest_sha256()?;
        if actual != self.manifest_sha256 {
            return Err(CustodianError::HashMismatch {
                artifact: format!("incident_{}_manifest.json", self.incident_id),
                expected: self.manifest_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Inputs required to construct and persist a Repair #5 incident archive manifest.
#[derive(Debug, Clone)]
pub struct IncidentArchiveInput<'a> {
    pub incident_id: &'a str,
    pub incident_kind: IncidentKind,
    pub created_utc: DateTime<Utc>,
    pub program_id: &'a str,
    pub panel_id: &'a str,
    pub attempt_id: &'a str,
    pub reason: &'a str,
    pub workspace_root: &'a Path,
    pub incident_dir: &'a Path,
    pub custodian_state_path: &'a Path,
    pub trials_ledger_path: &'a Path,
    pub attempt_history_path: &'a Path,
}

/// Persisted Repair #5 incident manifest and its canonical path/digest on disk.
#[derive(Debug, Clone)]
pub struct ArchivedIncident {
    pub manifest_path: PathBuf,
    pub manifest: IncidentManifest,
}

/// Resolve `git -C <workspace_root> rev-parse HEAD` with bounded timeout and deterministic fallback.
pub fn resolve_git_head(workspace_root: &Path) -> String {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "HEAD"]);
    match run_command_with_timeout(cmd, Duration::from_secs(10)) {
        Ok(out) if out.exit_code == Some(0) => {
            let candidate = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if candidate.len() == 40
                && candidate
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                candidate
            } else {
                GIT_HEAD_UNBORN_OR_UNAVAILABLE.to_owned()
            }
        }
        _ => GIT_HEAD_UNBORN_OR_UNAVAILABLE.to_owned(),
    }
}

fn collect_crates_source_paths(
    workspace_root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    skipped_forbidden: &mut Vec<String>,
) -> Result<(), CustodianError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CustodianError::Io {
                path: dir.display().to_string(),
                message: format!("read_dir during incident source archival: {e}"),
            });
        }
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|e| CustodianError::Io {
            path: dir.display().to_string(),
            message: format!("read_dir entry: {e}"),
        })?;
        let path = entry.path();
        if has_forbidden_data_path_pattern(&path) {
            let rel = path
                .strip_prefix(workspace_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            skipped_forbidden.push(rel);
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(CustodianError::Io {
                    path: path.display().to_string(),
                    message: format!("file_type during incident archival: {e}"),
                });
            }
        };
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if file_type.is_dir() {
            if name_str == ".git" || name_str == "target" {
                continue;
            }
            collect_crates_source_paths(workspace_root, &path, out, skipped_forbidden)?;
        } else if file_type.is_file() {
            let is_rs = path.extension().and_then(|s| s.to_str()) == Some("rs");
            let is_cargo = name_str == "Cargo.toml";
            if is_rs || is_cargo {
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Compute a deterministic binary SHA-256 Merkle root over sorted file hash records.
pub fn compute_source_tree_merkle_sha256(files: &[FileHashRecord]) -> String {
    if files.is_empty() {
        return sha256_hex(b"EMPTY_SOURCE_TREE");
    }
    let mut level: Vec<String> = files
        .iter()
        .map(|f| {
            let leaf = format!("{}\0{}\0{}", f.relative_or_label, f.sha256, f.byte_len);
            sha256_hex(leaf.as_bytes())
        })
        .collect();
    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            let combined = format!("{left}:{right}");
            next_level.push(sha256_hex(combined.as_bytes()));
            i += 2;
        }
        level = next_level;
    }
    level
        .into_iter()
        .next()
        .unwrap_or_else(|| sha256_hex(b"EMPTY_SOURCE_TREE"))
}

fn collect_workspace_source_hashes(
    workspace_root: &Path,
) -> Result<(Vec<FileHashRecord>, String, Vec<String>), CustodianError> {
    let mut paths = Vec::new();
    let mut skipped_forbidden = Vec::new();
    for top in ["Cargo.toml", "Cargo.lock"] {
        let candidate = workspace_root.join(top);
        if candidate.is_file() {
            paths.push(candidate);
        }
    }
    let crates_dir = workspace_root.join("crates");
    if crates_dir.is_dir() {
        collect_crates_source_paths(
            workspace_root,
            &crates_dir,
            &mut paths,
            &mut skipped_forbidden,
        )?;
    }

    let mut records = Vec::with_capacity(paths.len());
    for p in paths {
        let rel = p
            .strip_prefix(workspace_root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        match sha256_file(&p) {
            Ok((sha256, byte_len)) => records.push(FileHashRecord {
                relative_or_label: rel,
                sha256,
                byte_len,
            }),
            Err(CustodianError::Io { message, .. })
                if message.contains("cannot find the file") || message.contains("No such file") => {
            }
            Err(err) => return Err(err),
        }
    }
    records.sort_by(|a, b| a.relative_or_label.cmp(&b.relative_or_label));
    records.dedup_by(|a, b| a.relative_or_label == b.relative_or_label);
    skipped_forbidden.sort();
    skipped_forbidden.dedup();
    let merkle = compute_source_tree_merkle_sha256(&records);
    Ok((records, merkle, skipped_forbidden))
}

/// Automatically build, atomically write, and fsync `incident_<incident_id>_manifest.json` (`Repair #5`).
pub fn write_incident_manifest(
    input: &IncidentArchiveInput<'_>,
) -> Result<ArchivedIncident, CustodianError> {
    guard_non_sealed_path(input.incident_dir)?;
    guard_non_sealed_path(input.workspace_root)?;

    let exe_path = std::env::current_exe().map_err(|e| CustodianError::Io {
        path: "<current_exe>".to_owned(),
        message: format!("resolve current_exe: {e}"),
    })?;
    let (current_exe_sha256, current_exe_byte_len) = sha256_file(&exe_path)?;
    let git_head = resolve_git_head(input.workspace_root);
    let (source_files, source_tree_merkle_sha256, skipped_forbidden_paths) =
        collect_workspace_source_hashes(input.workspace_root)?;

    let mut ledger_files = Vec::new();
    let anchor_path = attempt_history_anchor_path(input.attempt_history_path);
    let ledger_candidates = [
        ("attempt_history.anchor.json", anchor_path.as_path()),
        ("attempt_history.jsonl", input.attempt_history_path),
        ("custodian_state.json", input.custodian_state_path),
        ("trials_v7.jsonl", input.trials_ledger_path),
    ];
    for (label, path) in ledger_candidates {
        if path.is_file() {
            let (sha256, byte_len) = sha256_file(path)?;
            ledger_files.push(FileHashRecord {
                relative_or_label: label.to_owned(),
                sha256,
                byte_len,
            });
        }
    }
    ledger_files.sort_by(|a, b| a.relative_or_label.cmp(&b.relative_or_label));

    let mut manifest = IncidentManifest {
        schema_version: INCIDENT_MANIFEST_SCHEMA_VERSION.to_owned(),
        incident_id: input.incident_id.to_owned(),
        incident_kind: input.incident_kind,
        created_utc: format_utc_rfc3339(input.created_utc),
        program_id: input.program_id.to_owned(),
        panel_id: input.panel_id.to_owned(),
        attempt_id: input.attempt_id.to_owned(),
        reason: input.reason.to_owned(),
        workspace_root: input.workspace_root.display().to_string(),
        git_head,
        current_exe_path: exe_path.display().to_string(),
        current_exe_sha256,
        current_exe_byte_len,
        source_files,
        source_tree_merkle_sha256,
        skipped_forbidden_paths,
        ledger_files,
        manifest_sha256: String::new(),
    };
    manifest.manifest_sha256 = manifest.compute_manifest_sha256()?;

    let manifest_filename = format!("incident_{}_manifest.json", input.incident_id);
    let manifest_path = input.incident_dir.join(manifest_filename);
    let _ = atomic_write_json(&manifest_path, &manifest)?;

    Ok(ArchivedIncident {
        manifest_path,
        manifest,
    })
}
