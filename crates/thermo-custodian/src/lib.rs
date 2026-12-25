#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! THERMO-WORLD v7 Rank 0 Preregistration Custodian (`Six Structural Harness Repairs`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`,
//! zero network dependencies, zero lint suppression attributes).
//!
//! ## State-Machine Transition Table (`rust-code-standard.md` §1~2)
//!
//! | 대상과 범위 | 상태 | 전이 | 실패 | 복구 | 소유권과 정리 | 근거 |
//! |---|---|---|---|---|---|---|
//! | `PreregCustodian` (`src/custodian.rs`, `custodian_state.json`) | 단일 태그 `CustodianPhase`: `Sealed -> CandidatesRegistered -> SingleEvalArmed -> SingleEvalReturnsTouched -> Settled \| AbortedForensicHold`; `data_domain`, `thresholds`(엄격 도메인 범위 + `locked_v7_k2`), `thresholds_sha256`, `attempt_history_len`, `attempt_history_head_sha256`가 `record_sha256`에 봉인 | `seal_or_reseal` (`None->Sealed`, 임계값·도메인 검증 및 P0-8 별칭/구분자 폴딩 검사), `register_all_candidates_pre_return` (`Sealed->CandidatesRegistered`), `arm_single_evaluation` (`CandidatesRegistered->SingleEvalArmed`), `mark_returns_touched` (`SingleEvalArmed->SingleEvalReturnsTouched`, P0-8 재검사 후 `ReturnsAccessToken` 발급), `open_forward_returns` (파일 바이트 직접 날짜 스캔), `settle_evaluation` (`SingleEvalReturnsTouched->Settled` 또는 임계값/범위/무결성 위반 시 `AbortedForensicHold`) | 메모리 부족 시 `PreCustodianAbort`, 임계값 변조(`ThresholdsMismatch`)/증명 범위 초과(`PROOF_SCOPE_CEILING_MATCH`)/무결성 위반/nonce 재사용/토큰·증명 불일치 시 `abort_to_forensic_hold(...)?` 오류 전파로 `AbortedForensicHold` + 사건 매니페스트 자동 기록, 종료 상태 `Settled` 덮어쓰기 시 `StateTransitionDenied`, 11개 정형 경제 킬스위치 실패 시 `Settled{verdict:Fail, retired:true, next_stage_authorized:false}`(홀드 금지), `open_forward_returns` 2026+·범위초과·날짜부재 시 `DateCeilingViolation` | 크래시/OOM 뒤 `open` + `reconcile_interrupted_run`으로 슬롯 환불 없이 `AbortedForensicHold`; `open`/`load_for_audit`가 `custodian_state.json`의 장부 길이·헤드 해시 정합성과 v6 P0-8을 재검증; `abort_to_forensic_hold` 재호출 시 `incident_dir` 내부 정규 경로·`verify_integrity()`·해시·사건 신원/종류 5중 대조 | 임시 파일 + `sync_all` + `fs::rename` 원자 교체, `CustodianLockGuard` RAII 잠금/리스 해제 | `tests/rank0_six_repairs_adversarial.rs` 전 6개 수리 + P1-1~P1-4 및 적대적 회귀 시험 |
//! | `AttemptHistoryLedger` (`src/history.rs`, `attempt_history.jsonl` + `attempt_history.anchor.json`, 기본 `DEFAULT_ATTEMPT_HISTORY_PATH`) | 해시 체인 JSONL(`GENESIS_PREV_SHA256 -> entry_sha256`, 필수 `data_domain`·`thresholds`·`thresholds_sha256` 포함) + 자체 해시 앵커 `AttemptHistoryAnchor` + 컴파일 내장 `BUILTIN_PERMANENT_RETIREMENTS` 및 구분자 폴딩 v6 `P0-8` 가족 규칙 | `initialize_empty`(빈 앵커 생성), 매 읽기/추가 전 전체 체인+앵커 교차 검증 후 단일 줄 canonical JSON append + `sync_all` + 앵커 원자 갱신(`Seal`/`ReturnsTouched` 추가 시 P0-8 재검사); `check_reseal_allowed`가 `(program_id, panel_id)`와 구분자 폴딩 `DataDomainKey` 날짜 겹침 및 v6 `P0-8` 영구 차단 | 한 줄 변조·절단·공백·시퀀스 불일치·단일 파일 장부 삭제(`entry_count > 0` 앵커 존재)·앵커 누락/변조 시 `AttemptHistoryTampered` fail-closed; 사후/은퇴/도메인/P0-8 재봉인 시 `PostReturnResealForbidden`/`PanelRetiredResealForbidden`/`DomainRetiredResealForbidden` | `attempt_history.anchor.json`과 `custodian_state.json`이 단일 파일 장부 삭제·절단·교체를 탐지하고, OS 권한 밖 전체 디스크 삭제 시에도 컴파일 내장 `BUILTIN_PERMANENT_RETIREMENTS` 및 v6 `P0-8` 가족 차단이 바이너리 수준에서 유지 | 호출자 배타 OS 잠금(`CustodianLockGuard`) 하에 추가·`sync_all`·앵커 원자 교체 후 즉시 해제 | `tests/rank0_six_repairs_adversarial.rs` P0-8 별칭·구분자 폴딩·도메인 겹침·앵커 삭제/절단 변조 탐지 시험 |
//! | `TrialsLedger` (`src/history.rs`, `trials_v7.jsonl`) | 해시 체인 JSONL 후보 의도 장부 (`1..=2`개: 정확히 1 `Primary` + 최대 1 `NestedChallenger`) | `register_all_candidates_pre_return`에서만 배치 전체 원자적 append + `sync_all` 후 등록 잠금 | `0`개/`3+`개/역할 위반/중복 ID 시 `InvalidCandidateBatch`, 등록 전 arm/returns 시 `CandidatesNotRegistered`, `returns_touched` 또는 잠금 후 재등록 시 `PostReturnRegistrationDenied`, 장부 변조 시 `TrialsLedgerTampered` | 부분 등록 방지(배치 검증 통과 후 단일 버퍼 쓰기+`sync_all`), 크래시 후 재열기 시 전체 체인 재검증 | `CustodianLockGuard`로 직렬화 후 RAII 해제 | `tests/rank0_six_repairs_adversarial.rs` 배치 경계 및 사후 `C2` 등록 거부 시험 |
//! | `CustodianLockGuard` (`src/canonical.rs`, `<target>.lock` + `<target>.lease.json`) | OS 파일 배타 잠금 + `(pid, process_start_ticks_or_token, cmd_tag)` 만료 시각 리스 | `acquire`가 제한시간 내 `try_lock` 후 기존 `.lease.json` 무결성·생존 소유자 대조 및 `fence_epoch` 증가, `Drop` 시 본인 소유 리스 제거 및 `unlock` | 제한시간 초과, 생존 소유자 충돌, 또는 `.lease.json` 손상/잘못된 만료시각 시 `LockOwnershipConflict` fail-closed(`fence_epoch` 1 초기화 금지) | 정상 파싱된 만료·종료 소유자의 리스만 `fence_epoch + 1`로 인계 | 생성자가 RAII 가드 소유, `Drop`에서 리스·잠금 해제 | 단위 및 통합 시험(손상 `.lease.json` fail-closed 포함) |
//! | `RuntimeProbeHarness` & Sealed `HostResourceProbe` (`src/probes.rs`, `ScopedPathAuditor`, `CheckedFixedPointAccumulator`, `WindowsHostResourceProbe`, feature-gated `MockHostResourceProbe`) | 외부 구현 불가 봉인(sealed) 트레이트 `HostResourceProbe`, 비위조 `MeasuredRuntimeProof`(비공개 필드, `probe_kind` 포함), 단조 증가 `sealed_or_holdout_paths_touched`·`date_ceiling_breaches_observed`·`overflow_count`, 유한 제한시간 CIM 조회 자식 프로세스 | 파일 열기·바이트 날짜 스캔(`read_dated_bytes`: `YYYY-MM-DD`/`YYYY/MM/DD`/`YYYY\/MM\/DD`/8자리 `YYYYMMDD`/양·음 오프셋)/산술 연산/OS 조회 실측값과 `probe_kind`를 `measure_and_seal`이 단일 `MeasuredRuntimeProof`로 봉인; 기본 프로덕션 빌드는 `MockHostResourceProbe` 제외 및 `probe_kind == "WindowsHostResourceProbe"` 강제(`SettledReceipt::verify_integrity` 포함) | 금지 패턴(`2026`/`holdout`/`sealed`·허용 루트 밖) 차단+카운트, 파일 내 2026+·오형식·붙여쓴 날짜 차단+카운트, 비인가/공백 `probe_kind` 차단, `i128` 오버플로 카운트, `FreeVirtualMemory < min` 시 `PreCustodianAbort`, 활성 자식 `>= 1` 시 `AbortedForensicHold`, 프로브 시간 초과 시 강제 `kill`+`wait` | 카운터 초기화 메서드 없음(단조 보존); 타임아웃 시 자식 즉시 종료·회수로 고아 프로세스 `0` 유지 | `run_command_with_timeout`가 자식 생성·파이프 스레드·종료 회수 전담; 테스트의 슬리핑 자식은 RAII `Drop`으로 강제 종료·회수 | `tests/rank0_six_repairs_adversarial.rs` 실측 Windows CIM(`probe_kind="WindowsHostResourceProbe"`), 봉인 프로브, 파일 바이트 2026 변형 스캔, OOM 모의, `i128::MAX+1`, `2026`/holdout 경로 차단 시험 |
//! | `IncidentManifest` (`src/incident.rs`, `incident_<id>_manifest.json`) | 불변 사건 매니페스트(`PreCustodianAbort` \| `AbortedForensicHold`), 자체 `manifest_sha256` 봉인(`skipped_forbidden_paths` 포함) | `write_incident_manifest`가 실행 파일 SHA-256, `git rev-parse HEAD`(`UNBORN_OR_UNAVAILABLE` 폴백), 정렬된 `crates/**/*.rs`+`Cargo.toml`+`Cargo.lock` 해시(정확히 `.git`/`target`만 제외하고 `target_*` 크레이트는 포함, 금지 패턴 경로는 비열람 채 `skipped_forbidden_paths`에 명시 기록) 및 이진 Merkle 루트, 기존 장부+앵커 해시를 원자적 기록+`sync_all` | 저장 경로가 sealed/holdout이거나 I/O 오류 시 오류 반환; git 미커밋 시 결정적 폴백 문자열 기록 | 이미 `AbortedForensicHold`인 경우 재호출 시 `incident_dir` 경계·`verify_integrity()`·해시·사건 신원/종류 대조 후 기존 매니페스트 보존(변조/스왑/외부 경로 시 fail-closed); `Settled`는 덮어쓰기 불가 | 임시 파일 `RemoveOnDrop` + 원자 rename; `git` 서브프로세스 제한시간 회수 | `tests/rank0_six_repairs_adversarial.rs` 디스크 매니페스트·실행파일 SHA-256·40-hex `git HEAD`·`crates/target_metrics` 포함·`skipped_forbidden_paths`·재호출 변조/스왑/경계 탐지 시험 |

pub mod canonical;
pub mod custodian;
pub mod error;
pub mod history;
pub mod incident;
pub mod probes;

pub use canonical::{
    Clock, FakeClock, HARD_MAX_DATE_STR, HARD_MAX_DATE_YYYYMMDD, HARD_MAX_UTC_STR, HardDateCeiling,
    LocalProcessInspector, Pre2026Ceiling, ProcessIdentity, ProcessInspector,
    ScannedFileDateBounds, SystemClock, WindowsProcessInspector, check_no_bracketed_g6_token,
    format_utc_rfc3339, guard_non_sealed_path, scan_bytes_for_date_bounds, sha256_file, sha256_hex,
    validate_date_ceiling, validate_sha256_hex, validate_utc_datetime_ceiling,
    validate_utc_rfc3339_ceiling,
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
