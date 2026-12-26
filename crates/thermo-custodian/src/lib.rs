#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! THERMO-CORE Rank 0 Preregistration Custodian (`Six Structural Harness Repairs` + `CP12 P1-A/P1-B`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`,
//! zero network dependencies, zero lint suppression attributes).
//! Note: `HARD_MAX_DATE_YYYYMMDD = 2025_12_31` remains hard-locked (`G6_APPROVED = false`);
//! any `2027+` live/paper trial requires a separately approved ceiling change.
//!
//! ## State-Machine Transition Table (`rust-code-standard.md` §1~2)
//!
//! | 대상과 범위 | 상태 | 전이 | 실패 | 복구 | 소유권과 정리 | 근거 |
//! |---|---|---|---|---|---|---|
//! | `PreregCustodian` (`src/custodian.rs`, `custodian_state.json`) | 단일 태그 `CustodianPhase`: `Sealed -> CandidatesRegistered -> SingleEvalArmed -> SingleEvalReturnsTouched -> Settled \| AbortedForensicHold`; `data_domain`, `thresholds`(`locked_v7_k2` 또는 `beta_trend_carry_charter`), `thresholds_sha256`, `attempt_history_len`, `attempt_history_head_sha256`가 `record_sha256`에 봉인; 프로덕션 빌드에서 `attempt_history_path` 비공개 고정 | `seal_or_reseal` (`None->Sealed`), `register_all_candidates_pre_return` (`Sealed->CandidatesRegistered`), `arm_single_evaluation` (`CandidatesRegistered->SingleEvalArmed`), `mark_returns_touched` (`SingleEvalArmed->SingleEvalReturnsTouched`, `P1-A` 배타 락 내부 중복·도메인 겹침 검사 후 `ReturnsAccessToken` 발급), `open_forward_returns` (`ScopedPathAuditor` 토큰 바인딩 + `pub(crate) read_dated_bytes` 바이트 날짜 스캔), `settle_evaluation` (`SingleEvalReturnsTouched->Settled` 또는 무결성·토큰-감사자 바인딩 불일치 시 `AbortedForensicHold`) | 메모리 부족 시 `PreCustodianAbort`, `P1-A` 이중 핸들/이중 Arm/도메인 겹침/스냅샷 복원/크래시 재발급 시 `PostReturnResealForbidden`/`DomainRetiredResealForbidden`, `P1-B` 미열람·`read_bytes` 디코이·타 토큰 감사자(`AUDITOR_TOKEN_BINDING_MISMATCH`)·선택적 ADMM 위반 시 `AbortedForensicHold` + 사건 매니페스트 자동 기록, 경제 킬스위치 실패 시 `Settled{verdict:Fail, retired:true, next_stage_authorized:false}` | 크래시/OOM 뒤 `open` + `reconcile_interrupted_run`으로 슬롯 환불 없이 `AbortedForensicHold`; 저메모리 `open()`이 `PreCustodianAbort`를 추가해도 tail-equality 잠금 없이 정상 재개 가능(`P1-A`) | 임시 파일 + `sync_all` + `fs::rename` 원자 교체, `CustodianLockGuard` RAII 잠금/리스 해제 | `tests/rank0_six_repairs_adversarial.rs` 전 6개 수리 + P1-1~P1-4 + CP12 P1-A/P1-B·선택적 ADMM·베타 임계값 시험 |
//! | `AttemptHistoryLedger` (`src/history.rs`, `attempt_history.jsonl` + `attempt_history.anchor.json`, 기본 `DEFAULT_ATTEMPT_HISTORY_PATH`) | 해시 체인 JSONL(`GENESIS_PREV_SHA256 -> entry_sha256`, 필수 `data_domain`·`thresholds`·`thresholds_sha256` 포함) + 자체 해시 앵커 `AttemptHistoryAnchor` + 컴파일 내장 `BUILTIN_PERMANENT_RETIREMENTS` 및 구분자 폴딩 v6 `P0-8` 가족 규칙 | `initialize_empty`, 배타 OS 잠금 하 `append_event`가 `ReturnsTouched` 추가 직전 기존 장부 전체에서 동일 패널 및 겹치는 도메인의 기존 `returns_touched`/`retired` 부재를 강제(`P1-A`), `sync_all` + 앵커 원자 갱신 | 변조·절단·공백·시퀀스 불일치·앵커 불일치 시 `AttemptHistoryTampered` fail-closed; 사후/은퇴/도메인/P0-8 재봉인 및 동시·재발급 `ReturnsTouched` 시 `PostReturnResealForbidden`/`PanelRetiredResealForbidden`/`DomainRetiredResealForbidden` | `attempt_history.anchor.json`과 `custodian_state.json` 교차 탐지 + 바이너리 내장 `P0-8` 유지 | 호출자 배타 OS 잠금(`CustodianLockGuard`) 하에 추가·`sync_all`·앵커 원자 교체 후 즉시 해제 | `tests/rank0_six_repairs_adversarial.rs` P1-A 5대 동시·스냅샷·크래시·도메인 겹침 시험 |
//! | `TrialsLedger` (`src/history.rs`, `trials_v7.jsonl`) | 해시 체인 JSONL 후보 의도 장부 (`1..=2`개: 정확히 1 `Primary` + 최대 1 `NestedChallenger`) | `register_all_candidates_pre_return`에서만 배치 전체 원자적 append + `sync_all` 후 등록 잠금 | `0`개/`3+`개/역할 위반/중복 ID 시 `InvalidCandidateBatch`, 등록 전 arm/returns 시 `CandidatesNotRegistered`, `returns_touched` 또는 잠금 후 재등록 시 `PostReturnRegistrationDenied`, 장부 변조 시 `TrialsLedgerTampered` | 부분 등록 방지(배치 검증 통과 후 단일 버퍼 쓰기+`sync_all`), 크래시 후 재열기 시 전체 체인 재검증 | `CustodianLockGuard`로 직렬화 후 RAII 해제 | `tests/rank0_six_repairs_adversarial.rs` 배치 경계 및 사후 `C2` 등록 거부 시험 |
//! | `CustodianLockGuard` (`src/canonical.rs`, `<target>.lock` + `<target>.lease.json`) | OS 파일 배타 잠금 + `(pid, process_start_ticks_or_token, cmd_tag)` 만료 시각 리스 | `acquire`가 제한시간 내 `try_lock` 후 기존 `.lease.json` 무결성·생존 소유자 대조 및 `fence_epoch` 증가, `Drop` 시 본인 소유 리스 제거 및 `unlock` | 제한시간 초과, 생존 소유자 충돌, 또는 `.lease.json` 손상/잘못된 만료시각 시 `LockOwnershipConflict` fail-closed(`fence_epoch` 1 초기화 금지) | 정상 파싱된 만료·종료 소유자의 리스만 `fence_epoch + 1`로 인계 | 생성자가 RAII 가드 소유, `Drop`에서 리스·잠금 해제 | 단위 및 통합 시험(손상 `.lease.json` fail-closed 포함) |
//! | `RuntimeProbeHarness` & Sealed `HostResourceProbe` (`src/probes.rs`, `ScopedPathAuditor`, `CheckedFixedPointAccumulator`, `WindowsHostResourceProbe`, feature-gated `MockHostResourceProbe`) | 봉인 트레이트 `HostResourceProbe`, 비위조 `MeasuredRuntimeProof`(`auditor_history_entry_sha256`, 선택적 `Option<f64>` ADMM 포함), `open_read` 제거, `pub(crate) read_dated_bytes`, `read_bytes` 사용 시 `undated_reads_observed` 단조 오염 | `open_forward_returns`가 감사자를 토큰의 `history_entry_sha256`에 바인딩하고 바이트 날짜 스캔 후 `measure_and_seal`이 단일 `MeasuredRuntimeProof` 봉인; 미스캔(`None`) 또는 `read_bytes` 오염 시 `date_ceiling_ok=false` 무조건 차단(`P1-B`) | 금지 패턴(`2026`/`holdout`/`sealed`·허용 루트 밖)·미스캔·`read_bytes` 디코이·타 토큰 감사자·선택적 ADMM 편측 누락/초과·`i128` 오버플로·활성 자식 `>= 1` 모두 fail-closed(`AbortedForensicHold`) | 카운터 초기화 메서드 없음(단조 보존); 타임아웃 시 자식 즉시 종료·회수로 고아 프로세스 `0` 유지 | `run_command_with_timeout`가 자식 생성·파이프 스레드·종료 회수 전담; 테스트의 슬리핑 자식은 RAII `Drop`으로 강제 종료·회수 | `tests/rank0_six_repairs_adversarial.rs` P1-B 미열람·디코이·타 감사자·선택적 ADMM `None`·베타 임계값 시험 |
//! | `IncidentManifest` (`src/incident.rs`, `incident_<id>_manifest.json`) | 불변 사건 매니페스트(`PreCustodianAbort` \| `AbortedForensicHold`), 자체 `manifest_sha256` 봉인(`skipped_forbidden_paths` 포함) | `write_incident_manifest`가 실행 파일 SHA-256, `git rev-parse HEAD`(`UNBORN_OR_UNAVAILABLE` 폴백), 정렬된 `crates/**/*.rs`+`Cargo.toml`+`Cargo.lock` 해시(정확히 `.git`/`target`만 제외하고 `target_*` 크레이트는 포함, 금지 패턴 경로는 비열람 채 `skipped_forbidden_paths`에 명시 기록) 및 이진 Merkle 루트, 기존 장부+앵커 해시를 원자적 기록+`sync_all` | 저장 경로가 sealed/holdout이거나 I/O 오류 시 오류 반환; git 미커밋 시 결정적 폴백 문자열 기록 | 이미 `AbortedForensicHold`인 경우 재호출 시 `incident_dir` 경계·`verify_integrity()`·해시·사건 신원/종류 대조 후 기존 매니페스트 보존(변조/스왑/외부 경로 시 fail-closed); `Settled`는 덮어쓰기 불가 | 임시 파일 `RemoveOnDrop` + 원자 rename; `git` 서브프로세스 제한시간 회수 | `tests/rank0_six_repairs_adversarial.rs` 디스크 매니페스트·실행파일 SHA-256·40-hex `git HEAD`·`crates/target_metrics` 포함·`skipped_forbidden_paths`·재호출 변조/스왑/경계 탐지 시험 |

pub mod canonical;
pub mod custodian;
pub mod error;
pub mod history;
pub mod incident;
pub mod probes;

pub use canonical::{
    Clock, DateScanPolicy, FakeClock, HARD_MAX_DATE_STR, HARD_MAX_DATE_YYYYMMDD, HARD_MAX_UTC_STR,
    HardDateCeiling, LocalProcessInspector, Pre2026Ceiling, ProcessIdentity, ProcessInspector,
    ScannedFileDateBounds, SystemClock, WindowsProcessInspector, check_no_bracketed_g6_token,
    format_utc_rfc3339, guard_non_sealed_path, scan_bytes_for_date_bounds, scan_bytes_with_policy,
    sha256_file, sha256_hex, validate_binary_extracted_timestamps, validate_date_ceiling,
    validate_sha256_hex, validate_utc_datetime_ceiling, validate_utc_rfc3339_ceiling,
};
pub use custodian::{
    ArmRequest, CustodianAuditEvent, CustodianConfig, CustodianPhase, CustodianRecord,
    EconomicEvaluationOutcome, EconomicKillSwitches, EconomicThresholds, OpenedForwardReturns,
    PreregCustodian, ReturnsAccessToken, SealRequest, SettleRequest, SettledReceipt,
};
pub use error::CustodianError;
pub use history::{
    AppendCandidateBatchRequest, AttemptHistoryAnchor, AttemptHistoryEntry,
    AttemptHistoryEventKind, AttemptHistoryLedger, BUILTIN_PERMANENT_RETIREMENTS,
    BuiltinPermanentRetirement, CandidateRole, CandidateSpec, DEFAULT_ATTEMPT_HISTORY_PATH,
    DataDomainKey, EconomicVerdict, GENESIS_PREV_SHA256, NewAttemptHistoryEvent,
    TrialCandidateIntentEntry, TrialsLedger, V6_P0_8_CLOSURE_RECEIPT_FILE,
    V6_P0_8_CLOSURE_RECEIPT_SHA256, attempt_history_anchor_path,
    check_builtin_permanent_retirements, fold_domain_identifier,
};
pub use incident::{
    ArchivedIncident, FileHashRecord, GIT_HEAD_UNBORN_OR_UNAVAILABLE, IncidentArchiveInput,
    IncidentKind, IncidentManifest, compute_source_tree_merkle_sha256, resolve_git_head,
    write_incident_manifest,
};
pub use probes::{
    BlockedPathAudit, CheckedFixedPointAccumulator, ChildProcessInfo, DEFAULT_MIN_FREE_VIRT_BYTES,
    HostResourceProbe, HostResourceSample, MeasuredRuntimeProof, OpenedFileAudit,
    PRODUCTION_HOST_PROBE_KIND, ProbeMeasurementInput, RuntimeIntegritySnapshot,
    RuntimeProbeHarness, ScopedPathAuditor, WindowsHostResourceProbe, validate_probe_kind,
};
#[cfg(any(test, feature = "test-mocks"))]
pub use probes::{MOCK_HOST_PROBE_KIND, MockHostResourceProbe};
