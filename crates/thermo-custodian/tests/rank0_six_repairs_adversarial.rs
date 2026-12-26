#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use chrono::{DateTime, TimeZone, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;
use thermo_custodian::canonical::CustodianLockGuard;
use thermo_custodian::{
    ArmRequest, AttemptHistoryEventKind, AttemptHistoryLedger, BUILTIN_PERMANENT_RETIREMENTS,
    CandidateRole, CandidateSpec, CheckedFixedPointAccumulator, CustodianConfig, CustodianError,
    CustodianPhase, CustodianRecord, DEFAULT_ATTEMPT_HISTORY_PATH, DEFAULT_MIN_FREE_VIRT_BYTES,
    DataDomainKey, EconomicKillSwitches, EconomicThresholds, EconomicVerdict, GENESIS_PREV_SHA256,
    GIT_HEAD_UNBORN_OR_UNAVAILABLE, HostResourceProbe, IncidentArchiveInput, IncidentKind,
    IncidentManifest, LocalProcessInspector, MOCK_HOST_PROBE_KIND, MockHostResourceProbe,
    NewAttemptHistoryEvent, PRODUCTION_HOST_PROBE_KIND, PreregCustodian, ProbeMeasurementInput,
    ReturnsAccessToken, RuntimeProbeHarness, ScopedPathAuditor, SealRequest, SettleRequest,
    SettledReceipt, TrialsLedger, V6_P0_8_CLOSURE_RECEIPT_FILE, V6_P0_8_CLOSURE_RECEIPT_SHA256,
    WindowsHostResourceProbe, compute_source_tree_merkle_sha256, resolve_git_head, sha256_file,
    sha256_hex, validate_probe_kind, write_incident_manifest,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scratch_root() -> PathBuf {
    std::env::temp_dir().join("thermo_core_rank0_test_scratch")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
static LIVE_OS_CHILD_LOCK: Mutex<()> = Mutex::new(());

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("case_{}_{}_{}", std::process::id(), seq, label);
        let path = scratch_root().join(dir_name);
        if path.exists() {
            fs::remove_dir_all(&path)?;
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildReapGuard(Option<Child>);

impl ChildReapGuard {
    fn spawn_sleeping_powershell() -> Result<Self, Box<dyn std::error::Error>> {
        let child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        // Wait briefly so the child process registers in Windows Win32_Process table.
        thread::sleep(Duration::from_millis(250));
        Ok(Self(Some(child)))
    }

    fn reap_now(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.reap_now();
    }
}

fn utc(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Result<DateTime<Utc>, String> {
    Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .ok_or_else(|| format!("invalid UTC date {year}-{month}-{day}T{hour}:{min}:{sec}Z"))
}

fn dummy_sha(tag: &str) -> String {
    sha256_hex(tag.as_bytes())
}

fn clean_candidates() -> Vec<CandidateSpec> {
    vec![
        CandidateSpec {
            candidate_id: "C1_PRIMARY_RV".to_owned(),
            role: CandidateRole::Primary,
            spec_sha256: dummy_sha("spec_c1_primary"),
            description: "Primary commodity and rates variance relative-value specification"
                .to_owned(),
        },
        CandidateSpec {
            candidate_id: "C2_NESTED_CHALLENGER".to_owned(),
            role: CandidateRole::NestedChallenger,
            spec_sha256: dummy_sha("spec_c2_challenger"),
            description: "Nested challenger with maturity-weighted skew control".to_owned(),
        },
    ]
}

fn clean_economics() -> EconomicKillSwitches {
    EconomicKillSwitches {
        annualized_turnover: 12.0,
        annualized_friction_bps: 65.0,
        max_single_day_gap_loss_frac: 0.015,
        seasonality_r2: 0.04,
        net_sharpe: 1.25,
        net_t_stat: 3.10,
        spanning_t_stat: 2.45,
        crash_loss_frac: 0.06,
        worst_monthly_period_loss_frac: 0.045,
        intramonth_shadow_loss_frac: 0.085,
        max_single_root_pnl_share: 0.22,
        additional_economic_failures: Vec::new(),
    }
}

fn k2_domain() -> DataDomainKey {
    DataDomainKey {
        dataset_id: "glbx.mdp3".to_owned(),
        asset_class: "commodity_rates_futures_options".to_owned(),
        date_start: "2010-06-06".to_owned(),
        date_end: "2021-12-31".to_owned(),
    }
}

fn k3_domain() -> DataDomainKey {
    DataDomainKey {
        dataset_id: "glbx.mdp3".to_owned(),
        asset_class: "commodity_rates_futures_options".to_owned(),
        date_start: "2022-01-01".to_owned(),
        date_end: "2025-12-31".to_owned(),
    }
}

fn isolated_domain(tag: &str, end_date: &str) -> DataDomainKey {
    DataDomainKey {
        dataset_id: format!("glbx.synthetic.{tag}"),
        asset_class: format!("synthetic_class_{tag}"),
        date_start: "2010-06-06".to_owned(),
        date_end: end_date.to_owned(),
    }
}

fn make_config(
    temp: &TempTestDir,
    program_id: &str,
    panel_id: &str,
    ledger_subdir: &str,
    inspector: &LocalProcessInspector,
) -> CustodianConfig {
    let ledger_dir = temp.path().join(ledger_subdir);
    let history_path = temp
        .path()
        .join("parent_ledger")
        .join("attempt_history.jsonl");
    let incident_dir = temp.path().join("incidents");
    CustodianConfig::new(
        program_id,
        panel_id,
        ledger_dir,
        workspace_root(),
        inspector.self_identity().clone(),
    )
    .with_attempt_history_path(history_path)
    .with_incident_dir(incident_dir)
    .with_min_free_virt_bytes(DEFAULT_MIN_FREE_VIRT_BYTES)
}

fn write_clean_report(
    temp: &TempTestDir,
    name: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let p = temp.path().join("reports").join(name);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &p,
        b"THERMO-WORLD v7 K2 clean deterministic report artifact\n",
    )?;
    Ok(p)
}

fn read_clean_dated_auditor(
    custodian: &PreregCustodian,
    token: &ReturnsAccessToken,
    data_dir: &Path,
) -> Result<ScopedPathAuditor, Box<dyn std::error::Error>> {
    fs::create_dir_all(data_dir)?;
    let f = data_dir.join("returns_dated_2021.csv");
    if !f.exists() {
        fs::write(&f, b"date,ret\n2010-06-06,0.001\n2021-12-31,0.002\n")?;
    }
    let mut auditor = ScopedPathAuditor::new_for_token(vec![data_dir.to_path_buf()], token)?;
    let _ = custodian.open_forward_returns(token, &mut auditor, &f)?;
    Ok(auditor)
}

#[test]
fn default_attempt_history_constant_and_config_default() -> TestResult {
    assert_eq!(
        DEFAULT_ATTEMPT_HISTORY_PATH,
        r"C:\dev\thermo-core-ledger\attempt_history.jsonl"
    );
    let temp = TempTestDir::new("default_path")?;
    let inspector = LocalProcessInspector::new("test-default");
    let cfg = CustodianConfig::new(
        "THERMO_V7",
        "K2_PANEL",
        temp.path().join("ledger"),
        workspace_root(),
        inspector.self_identity().clone(),
    );
    assert_eq!(
        cfg.attempt_history_path(),
        Path::new(DEFAULT_ATTEMPT_HISTORY_PATH)
    );
    Ok(())
}

#[test]
fn repair1_economic_fail_settles_cleanly_not_forensic_hold_and_blocks_reseal() -> TestResult {
    let temp = TempTestDir::new("repair1_econ_fail")?;
    let inspector = LocalProcessInspector::new("test-repair1-fail");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);

    let data_dir = temp.path().join("data_k2");
    fs::create_dir_all(&data_dir)?;
    let returns_file = data_dir.join("returns_k2_2021.csv");
    fs::write(&returns_file, b"date,root,ret\n2021-12-31,CL,0.0012\n")?;

    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;
    let t0 = utc(2025, 12, 24, 10, 0, 0)?;
    let cfg = make_config(
        &temp,
        "THERMO_V7_RV",
        "K2_2010_2021",
        "ledger_a",
        &inspector,
    );
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "attempt-k2-001".to_owned(),
            prereg_sha256: dummy_sha("prereg_k2_v7"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: t0,
        },
        &mock_host,
        &inspector,
    )?;

    let registered = custodian.register_all_candidates_pre_return(
        &clean_candidates(),
        utc(2025, 12, 24, 10, 1, 0)?,
        &inspector,
    )?;
    assert_eq!(registered.len(), 2);

    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-k2-001-unique-entropy-9999".to_owned(),
            now_utc: utc(2025, 12, 24, 10, 2, 0)?,
        },
        &inspector,
    )?;

    let token = custodian.mark_returns_touched(
        "attempt-k2-001",
        utc(2025, 12, 24, 10, 3, 0)?,
        &inspector,
    )?;

    let mut auditor = ScopedPathAuditor::new(vec![data_dir])?;
    let opened = custodian.open_forward_returns(&token, &mut auditor, &returns_file)?;
    assert!(!opened.bytes.is_empty());
    assert_eq!(opened.max_date_observed.to_string(), "2021-12-31");

    let mut acc = CheckedFixedPointAccumulator::new(1_000_000);
    let _ = acc.checked_add(12_000)?;
    let _ = acc.checked_scale(100, 100)?;

    let report_path = write_clean_report(&temp, "k2_econ_fail_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7_RV".to_owned(),
            panel_id: "K2_2010_2021".to_owned(),
            attempt_id: "attempt-k2-001".to_owned(),
            trading_days_evaluated: 2800,
            max_daily_nav_conservation_error: 1e-13,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(2e-12),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: opened.max_date_observed_utc,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 10, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(proof.check_all_clean().is_ok());

    // Economic kill-switches breach turnover (>14.0), friction (>160bp), and Sharpe (<0.75),
    // while cryptographic/system integrity is 100% clean.
    let mut failing_econ = clean_economics();
    failing_econ.annualized_turnover = 15.63;
    failing_econ.annualized_friction_bps = 183.6;
    failing_econ.net_sharpe = -0.985;

    let receipt_path = temp.path().join("receipts").join("k2_fail_receipt.json");
    let receipt = custodian.settle_evaluation(
        token,
        &proof,
        &failing_econ,
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: receipt_path.clone(),
            summary: "Clean economic refutation on turnover, friction, and Sharpe".to_owned(),
            now_utc: utc(2025, 12, 24, 10, 5, 0)?,
        },
        &inspector,
    )?;

    // MUST settle cleanly as FAIL with retired=true, NOT AbortedForensicHold!
    assert_eq!(receipt.verdict, EconomicVerdict::Fail);
    assert!(receipt.retired);
    assert!(!receipt.next_stage_authorized);
    assert_eq!(receipt.failed_economic_gates.len(), 3);
    assert!(receipt_path.is_file());

    match custodian.phase() {
        CustodianPhase::Settled {
            verdict,
            retired,
            failed_economic_gates,
            next_stage_authorized,
            ..
        } => {
            assert_eq!(*verdict, EconomicVerdict::Fail);
            assert!(*retired);
            assert!(!*next_stage_authorized);
            assert_eq!(failed_economic_gates.len(), 3);
        }
        other => return Err(format!("expected Settled phase, got {other:?}").into()),
    }

    // Re-open persisted state from disk and verify retirement flag is durably persisted.
    let reloaded = PreregCustodian::load_for_audit(cfg.clone())?;
    assert!(reloaded.record().retired);
    assert!(reloaded.record().returns_touched);
    assert!(!reloaded.record().next_stage_authorized);

    // Even after deleting ledger_a/, re-sealing the retired panel MUST be permanently blocked!
    fs::remove_dir_all(&cfg.ledger_dir)?;
    let reseal_cfg = make_config(
        &temp,
        "THERMO_V7_RV",
        "K2_2010_2021",
        "ledger_b",
        &inspector,
    );
    let err = PreregCustodian::seal_or_reseal(
        reseal_cfg,
        &SealRequest {
            attempt_id: "attempt-k2-002".to_owned(),
            prereg_sha256: dummy_sha("prereg_k2_v7_retry"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 11, 0, 0)?,
        },
        &mock_host,
        &inspector,
    );
    match err {
        Err(CustodianError::PanelRetiredResealForbidden {
            program_id,
            panel_id,
            prior_attempt_id,
            ..
        }) => {
            assert_eq!(program_id, "THERMO_V7_RV");
            assert_eq!(panel_id, "K2_2010_2021");
            assert_eq!(prior_attempt_id, "attempt-k2-001");
        }
        other => {
            return Err(format!(
                "expected PanelRetiredResealForbidden, got {:?}",
                other.err()
            )
            .into());
        }
    }
    Ok(())
}

#[test]
fn repair1_clean_economic_pass_and_individual_kill_switches() -> TestResult {
    let thresholds = EconomicThresholds::default_v7_k2();
    assert!((thresholds.max_annualized_turnover - 14.0).abs() < 1e-12);
    assert!((thresholds.max_annualized_friction_bps - 160.0).abs() < 1e-12);
    assert!((thresholds.max_single_day_gap_loss_frac - 0.04).abs() < 1e-12);
    assert!((thresholds.max_seasonality_r2 - 0.10).abs() < 1e-12);
    assert!((thresholds.min_net_sharpe - 0.75).abs() < 1e-12);
    assert!((thresholds.min_net_t_stat - 2.5).abs() < 1e-12);
    assert_eq!(thresholds.min_spanning_t_stat, Some(2.0));
    assert!((thresholds.max_crash_loss_frac - 0.10).abs() < 1e-12);
    assert!((thresholds.max_monthly_period_loss_frac - 0.075).abs() < 1e-12);
    assert!((thresholds.max_intramonth_shadow_loss_frac - 0.12).abs() < 1e-12);
    assert!((thresholds.max_single_root_pnl_share - 0.30).abs() < 1e-12);

    // 12x/yr monthly rebalance turnover = 12.0 MUST PASS cleanly.
    let pass_eval = clean_economics().evaluate(&thresholds)?;
    assert_eq!(pass_eval.verdict, EconomicVerdict::Pass);
    assert!(!pass_eval.retired);
    assert!(pass_eval.next_stage_authorized);
    assert!(pass_eval.failed_economic_gates.is_empty());

    // Verify all 11 typed economic kill-switches fail cleanly one by one.
    let mut cases: Vec<(&str, EconomicKillSwitches)> = Vec::new();
    let mut e1 = clean_economics();
    e1.annualized_turnover = 14.5;
    cases.push(("TURNOVER", e1));
    let mut e2 = clean_economics();
    e2.annualized_friction_bps = 160.1;
    cases.push(("FRICTION", e2));
    let mut e3 = clean_economics();
    e3.max_single_day_gap_loss_frac = 0.0401;
    cases.push(("GAP", e3));
    let mut e4 = clean_economics();
    e4.seasonality_r2 = 0.101;
    cases.push(("SEASONALITY", e4));
    let mut e5 = clean_economics();
    e5.net_sharpe = 0.74;
    cases.push(("SHARPE", e5));
    let mut e6 = clean_economics();
    e6.net_t_stat = 2.49;
    cases.push(("NET_T_STAT", e6));
    let mut e7 = clean_economics();
    e7.spanning_t_stat = 1.99;
    cases.push(("SPANNING_T_STAT", e7));
    let mut e8 = clean_economics();
    e8.crash_loss_frac = 0.101;
    cases.push(("CRASH_CAP", e8));
    let mut e9 = clean_economics();
    e9.worst_monthly_period_loss_frac = 0.076;
    cases.push(("MONTHLY_PERIOD_LOSS", e9));
    let mut e10 = clean_economics();
    e10.intramonth_shadow_loss_frac = 0.121;
    cases.push(("INTRAMONTH_SHADOW_LOSS", e10));
    let mut e11 = clean_economics();
    e11.max_single_root_pnl_share = 0.301;
    cases.push(("ROOT_CONCENTRATION", e11));
    assert_eq!(cases.len(), 11);

    for (tag, econ) in cases {
        let out = econ.evaluate(&thresholds)?;
        assert_eq!(out.verdict, EconomicVerdict::Fail);
        assert!(out.retired);
        assert!(!out.next_stage_authorized);
        assert!(
            out.failed_economic_gates.iter().any(|g| g.starts_with(tag)),
            "expected {tag} in {:?}",
            out.failed_economic_gates
        );
    }

    // Full end-to-end PASS flow authorizes next stage while still blocking re-seal of the same panel.
    let temp = TempTestDir::new("repair1_econ_pass")?;
    let inspector = LocalProcessInspector::new("test-repair1-pass");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data_k2");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(
        &temp,
        "THERMO_V7_RV",
        "K2_2010_2021",
        "ledger_k2",
        &inspector,
    );
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "attempt-k2-pass".to_owned(),
            prereg_sha256: dummy_sha("prereg_k2_pass"),
            data_domain: k2_domain(),
            thresholds: thresholds.clone(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 12, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 12, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-pass-unique-entropy-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 12, 2, 0)?,
        },
        &inspector,
    )?;
    let token = custodian.mark_returns_touched(
        "attempt-k2-pass",
        utc(2025, 12, 24, 12, 3, 0)?,
        &inspector,
    )?;
    let computed = custodian.evaluate_with_returns(&token, |tok| {
        assert_eq!(tok.attempt_id(), "attempt-k2-pass");
        Ok(1.25_f64)
    })?;
    assert!((computed - 1.25).abs() < 1e-12);

    let auditor = read_clean_dated_auditor(&custodian, &token, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "k2_pass_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7_RV".to_owned(),
            panel_id: "K2_2010_2021".to_owned(),
            attempt_id: "attempt-k2-pass".to_owned(),
            trading_days_evaluated: 2500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(1e-12),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 20, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 12, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    let receipt = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &thresholds,
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("k2_pass.json"),
            summary: "Clean PASS on K2".to_owned(),
            now_utc: utc(2025, 12, 24, 12, 5, 0)?,
        },
        &inspector,
    )?;
    assert_eq!(receipt.verdict, EconomicVerdict::Pass);
    assert!(!receipt.retired);
    assert!(receipt.next_stage_authorized);

    // Same panel cannot be re-sealed after returns were touched!
    let same_panel_retry = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "THERMO_V7_RV",
            "K2_2010_2021",
            "ledger_k2_retry",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "attempt-k2-retry".to_owned(),
            prereg_sha256: dummy_sha("prereg_k2_retry"),
            data_domain: k2_domain(),
            thresholds: thresholds.clone(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 12, 6, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        same_panel_retry,
        Err(CustodianError::PostReturnResealForbidden { .. })
    ));

    // Separate next-stage panel K3 with strictly disjoint dates (2022..2025) CAN be sealed cleanly.
    let k3 = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "THERMO_V7_RV",
            "K3_2022_2025",
            "ledger_k3",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "attempt-k3-001".to_owned(),
            prereg_sha256: dummy_sha("prereg_k3_v7"),
            data_domain: k3_domain(),
            thresholds,
            scope_max_date_utc: utc(2025, 12, 31, 23, 59, 59)?,
            now_utc: utc(2025, 12, 24, 12, 7, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    assert_eq!(k3.phase().variant_name(), "Sealed");
    Ok(())
}

#[test]
fn repair2_and_repair3_crash_after_returns_touched_blocks_reseal_across_ledger_rename_and_delete()
-> TestResult {
    let temp = TempTestDir::new("repair2_3_crash_reseal")?;
    let inspector = LocalProcessInspector::new("test-crash-reseal");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg1 = make_config(
        &temp,
        "THERMO_V7_RV",
        "K2_CRASH_PANEL",
        "ledger_v1",
        &inspector,
    );
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg1.clone(),
        &SealRequest {
            attempt_id: "attempt-oom-crash-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_crash_1"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 13, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates(),
        utc(2025, 12, 24, 13, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-crash-test-entropy-abcdef".to_owned(),
            now_utc: utc(2025, 12, 24, 13, 2, 0)?,
        },
        &inspector,
    )?;

    let token = custodian.mark_returns_touched(
        "attempt-oom-crash-1",
        utc(2025, 12, 24, 13, 3, 0)?,
        &inspector,
    )?;

    // Verify returns_touched=true is ALREADY persisted on disk before any forward return runs!
    let disk_state = PreregCustodian::load_for_audit(cfg1.clone())?;
    assert!(disk_state.record().returns_touched);
    assert_eq!(
        disk_state.record().returns_touched_attempt_id.as_deref(),
        Some("attempt-oom-crash-1")
    );
    assert!(disk_state.record().returns_touched_utc.is_some());

    // Simulate sudden OOM crash right after mark_returns_touched (never settling).
    drop(token);
    drop(custodian);

    // Reconciling the crashed state enters AbortedForensicHold + archives manifest.
    let mut crashed_loaded = PreregCustodian::open(
        cfg1.clone(),
        utc(2025, 12, 24, 13, 4, 0)?,
        &mock_host,
        &inspector,
    )?;
    let crash_manifest =
        crashed_loaded.reconcile_interrupted_run(utc(2025, 12, 24, 13, 4, 30)?, &inspector)?;
    crash_manifest.verify_integrity()?;
    assert_eq!(
        crash_manifest.incident_kind,
        IncidentKind::AbortedForensicHold
    );
    drop(crashed_loaded);

    // Attack 1: Rename ledger_v1 -> ledger_v1_quarantined and attempt fresh seal_or_reseal!
    let renamed = temp.path().join("ledger_v1_quarantined");
    fs::rename(&cfg1.ledger_dir, &renamed)?;

    let err_after_rename = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "THERMO_V7_RV",
            "K2_CRASH_PANEL",
            "ledger_v1",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "attempt-oom-bypass-2".to_owned(),
            prereg_sha256: dummy_sha("prereg_crash_bypass"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 13, 5, 0)?,
        },
        &mock_host,
        &inspector,
    );
    match err_after_rename {
        Err(CustodianError::PostReturnResealForbidden {
            prior_attempt_id, ..
        }) => assert_eq!(prior_attempt_id, "attempt-oom-crash-1"),
        other => {
            return Err(format!(
                "expected PostReturnResealForbidden after rename, got {:?}",
                other.err()
            )
            .into());
        }
    }

    // Attack 2: Completely delete renamed ledger dir and attempt seal_or_reseal into new path!
    fs::remove_dir_all(&renamed)?;
    let err_after_delete = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "THERMO_V7_RV",
            "K2_CRASH_PANEL",
            "ledger_brand_new",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "attempt-oom-bypass-3".to_owned(),
            prereg_sha256: dummy_sha("prereg_crash_bypass_3"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 13, 6, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        err_after_delete,
        Err(CustodianError::PostReturnResealForbidden { .. })
    ));
    Ok(())
}

#[test]
fn repair2_cross_panel_returns_token_rejected() -> TestResult {
    let temp = TempTestDir::new("repair2_cross_token")?;
    let inspector = LocalProcessInspector::new("test-cross-token");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let f = data_dir.join("clean.csv");
    fs::write(&f, b"date,ret\n2021-12-31,0.01\n")?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let mut cust_a = PreregCustodian::seal_or_reseal(
        make_config(&temp, "THERMO_V7", "PANEL_A", "ledger_a", &inspector),
        &SealRequest {
            attempt_id: "att-a".to_owned(),
            prereg_sha256: dummy_sha("prereg_a"),
            data_domain: isolated_domain("panel_a", "2021-12-31"),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 14, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_a.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 14, 1, 0)?,
        &inspector,
    )?;
    cust_a.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-panel-a-entropy-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 14, 2, 0)?,
        },
        &inspector,
    )?;
    let token_a = cust_a.mark_returns_touched("att-a", utc(2025, 12, 24, 14, 3, 0)?, &inspector)?;

    let mut cust_b = PreregCustodian::seal_or_reseal(
        make_config(&temp, "THERMO_V7", "PANEL_B", "ledger_b", &inspector),
        &SealRequest {
            attempt_id: "att-b".to_owned(),
            prereg_sha256: dummy_sha("prereg_b"),
            data_domain: isolated_domain("panel_b", "2021-12-31"),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 14, 4, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_b.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 14, 5, 0)?,
        &inspector,
    )?;
    cust_b.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-panel-b-entropy-654321".to_owned(),
            now_utc: utc(2025, 12, 24, 14, 6, 0)?,
        },
        &inspector,
    )?;
    let _token_b =
        cust_b.mark_returns_touched("att-b", utc(2025, 12, 24, 14, 7, 0)?, &inspector)?;

    let mut auditor = ScopedPathAuditor::new(vec![data_dir])?;
    let open_err = cust_b.open_forward_returns(&token_a, &mut auditor, &f);
    assert!(matches!(
        open_err,
        Err(CustodianError::ReturnsAccessTokenMismatch { .. })
    ));

    let mut closure_called = false;
    let eval_err = cust_b.evaluate_with_returns(&token_a, |_| {
        closure_called = true;
        Ok(())
    });
    assert!(matches!(
        eval_err,
        Err(CustodianError::ReturnsAccessTokenMismatch { .. })
    ));
    assert!(!closure_called);
    Ok(())
}

#[test]
fn repair3_attempt_history_tamper_detection_fails_closed() -> TestResult {
    let temp = TempTestDir::new("repair3_tamper")?;
    let inspector = LocalProcessInspector::new("test-tamper");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "TAMPER_PANEL", "ledger_1", &inspector);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-tamper-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_tamper"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 15, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 15, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-tamper-entropy-11111111".to_owned(),
            now_utc: utc(2025, 12, 24, 15, 2, 0)?,
        },
        &inspector,
    )?;
    let _tok =
        custodian.mark_returns_touched("att-tamper-1", utc(2025, 12, 24, 15, 3, 0)?, &inspector)?;

    let history_path = cfg.attempt_history_path().to_path_buf();
    let original = fs::read_to_string(&history_path)?;
    let ledger = AttemptHistoryLedger::new(&history_path)?;
    assert_eq!(ledger.verify_and_read_all()?.len(), 4);

    // Tamper A: flip returns_touched:true -> returns_touched:false trying to erase history!
    let tampered_flip = original.replace("\"returns_touched\":true", "\"returns_touched\":false");
    assert_ne!(tampered_flip, original);
    fs::write(&history_path, &tampered_flip)?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { line: 4, .. })
    ));
    let reseal_tampered = PreregCustodian::seal_or_reseal(
        make_config(&temp, "THERMO_V7", "TAMPER_PANEL", "ledger_2", &inspector),
        &SealRequest {
            attempt_id: "att-tamper-2".to_owned(),
            prereg_sha256: dummy_sha("prereg_tamper_2"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 15, 4, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        reseal_tampered,
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Tamper B: drop line 2 from chain (breaks seq + prev_entry_sha256).
    let lines: Vec<&str> = original.lines().collect();
    let dropped_line2 = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]);
    fs::write(&history_path, &dropped_line2)?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { line: 2, .. })
    ));

    // Tamper C: truncated trailing line.
    let truncated = format!("{}{{\"schema_version\":\"partial", original);
    fs::write(&history_path, &truncated)?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { line: 5, .. })
    ));
    Ok(())
}

#[test]
fn repair4_live_windows_host_resource_probe_clean_and_leaked_child_detection() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    let probe = WindowsHostResourceProbe::new();
    let clean_sample = probe.sample_host_resources(std::process::id())?;
    assert!(
        clean_sample.free_virt_bytes > 0,
        "expected live Windows FreeVirtualMemory > 0"
    );
    assert_eq!(
        clean_sample.active_child_processes, 0,
        "expected 0 leaked child processes when clean, saw {:?}",
        clean_sample.children
    );

    // Spawn a real sleeping child process under RAII cleanup and verify fail-closed detection.
    let temp = TempTestDir::new("repair4_live_child")?;
    let inspector = LocalProcessInspector::new("test-live-child");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "LIVE_CHILD_PANEL", "ledger", &inspector)
        .with_min_free_virt_bytes(1);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-live-child".to_owned(),
            prereg_sha256: dummy_sha("prereg_live_child"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 16, 0, 0)?,
        },
        &probe,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 16, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-live-child-entropy-888888".to_owned(),
            now_utc: utc(2025, 12, 24, 16, 2, 0)?,
        },
        &inspector,
    )?;
    let token = custodian.mark_returns_touched(
        "att-live-child",
        utc(2025, 12, 24, 16, 3, 0)?,
        &inspector,
    )?;

    let auditor = read_clean_dated_auditor(&custodian, &token, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "live_child_report.md")?;

    let mut sleeper = ChildReapGuard::spawn_sleeping_powershell()?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "LIVE_CHILD_PANEL".to_owned(),
            attempt_id: "att-live-child".to_owned(),
            trading_days_evaluated: 100,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(1e-13),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 16, 4, 0)?,
        },
        &auditor,
        &acc,
        &probe,
    )?;
    assert_eq!(proof.snapshot().probe_kind(), PRODUCTION_HOST_PROBE_KIND);
    assert!(proof.snapshot().require_production_probe().is_ok());
    assert!(
        proof.snapshot().active_child_processes() >= 1,
        "expected >= 1 active child process while sleeper is running"
    );

    // Reap sleeper immediately BEFORE running git inside incident archival, then verify clean host!
    sleeper.reap_now();

    let settle_res = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("should_not_exist.json"),
            summary: "Should abort due to leaked child process".to_owned(),
            now_utc: utc(2025, 12, 24, 16, 5, 0)?,
        },
        &inspector,
    );
    match settle_res {
        Err(CustodianError::RuntimeIntegrityBreach {
            invariant,
            manifest_path,
            ..
        }) => {
            assert_eq!(invariant, "ZERO_ACTIVE_CHILD_PROCESSES");
            assert!(manifest_path.is_file());
        }
        other => {
            return Err(format!("expected RuntimeIntegrityBreach, got {:?}", other).into());
        }
    }
    assert!(matches!(
        custodian.phase(),
        CustodianPhase::AbortedForensicHold {
            orphan_processes_unresolved: true,
            ..
        }
    ));

    // Confirm zero leaked child processes remain after cleanup.
    let post_cleanup = probe.sample_host_resources(std::process::id())?;
    assert_eq!(post_cleanup.active_child_processes, 0);
    Ok(())
}

#[test]
fn repair4_and_repair5_oom_pre_custodian_abort_archives_manifest_without_opening() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("repair4_5_oom_pre")?;
    let inspector = LocalProcessInspector::new("test-oom-pre");
    let oom_probe = MockHostResourceProbe::clean(512 * 1024 * 1024); // 512 MiB < 3 GiB
    let cfg = make_config(&temp, "THERMO_V7", "OOM_PANEL", "ledger", &inspector);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let res = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-oom-pre-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_oom"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 17, 0, 0)?,
        },
        &oom_probe,
        &inspector,
    );
    let (incident_id, manifest_path) = match res {
        Err(CustodianError::PreCustodianAbort {
            incident_id,
            manifest_path,
            ..
        }) => (incident_id, manifest_path),
        other => {
            return Err(format!("expected PreCustodianAbort, got {:?}", other.err()).into());
        }
    };

    // Custodian state MUST NOT have been created before abort!
    assert!(!cfg.custodian_state_path().exists());
    assert!(manifest_path.is_file());

    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let manifest: IncidentManifest = serde_json::from_str(&raw_manifest)?;
    manifest.verify_integrity()?;
    assert_eq!(manifest.incident_id, incident_id);
    assert_eq!(manifest.incident_kind, IncidentKind::PreCustodianAbort);

    let (actual_exe_sha, _) = sha256_file(&std::env::current_exe()?)?;
    assert_eq!(manifest.current_exe_sha256, actual_exe_sha);
    assert_eq!(manifest.git_head.len(), 40);
    assert_eq!(manifest.git_head, resolve_git_head(&workspace_root()));
    assert!(
        manifest
            .source_files
            .iter()
            .any(|f| f.relative_or_label == "Cargo.toml")
    );
    assert!(
        manifest
            .source_files
            .iter()
            .any(|f| f.relative_or_label == "crates/thermo-custodian/src/lib.rs")
    );
    assert_eq!(
        manifest.source_tree_merkle_sha256,
        compute_source_tree_merkle_sha256(&manifest.source_files)
    );

    // attempt_history.jsonl logged PreCustodianAbort with manifest hash and returns_touched=false.
    let history = AttemptHistoryLedger::new(cfg.attempt_history_path())?;
    let entries = history.verify_and_read_all()?;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].event_kind,
        AttemptHistoryEventKind::PreCustodianAbort
    );
    assert!(!entries[0].returns_touched);
    assert!(!entries[0].retired);
    assert_eq!(
        entries[0].incident_manifest_sha256.as_deref(),
        Some(manifest.manifest_sha256.as_str())
    );

    // Once host memory recovers, a new attempt_id CAN seal (pre-return abort did not touch returns).
    let healthy_probe = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let recovered = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-oom-recovered-2".to_owned(),
            prereg_sha256: dummy_sha("prereg_oom_2"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 17, 5, 0)?,
        },
        &healthy_probe,
        &inspector,
    )?;
    assert_eq!(recovered.phase().variant_name(), "Sealed");

    // Opening existing custodian when memory drops below threshold ALSO fails closed pre-custodian.
    let open_oom = PreregCustodian::open(cfg, utc(2025, 12, 24, 17, 6, 0)?, &oom_probe, &inspector);
    assert!(matches!(
        open_oom,
        Err(CustodianError::PreCustodianAbort { .. })
    ));
    Ok(())
}

#[test]
fn repair4_checked_fixed_point_overflow_causes_forensic_hold() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("repair4_overflow")?;
    let inspector = LocalProcessInspector::new("test-overflow");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let mut acc = CheckedFixedPointAccumulator::new(i128::MAX);
    assert_eq!(acc.overflow_count(), 0);
    let add_err = acc.checked_add(1);
    assert!(matches!(
        add_err,
        Err(CustodianError::FixedPointOverflow {
            overflow_count: 1,
            ..
        })
    ));
    let div0_err = acc.checked_scale(1, 0);
    assert!(matches!(
        div0_err,
        Err(CustodianError::FixedPointOverflow {
            overflow_count: 2,
            ..
        })
    ));
    assert_eq!(acc.overflow_count(), 2);

    let cfg = make_config(&temp, "THERMO_V7", "OVERFLOW_PANEL", "ledger", &inspector);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-ovf-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_ovf"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 18, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 18, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-overflow-test-entropy-7777".to_owned(),
            now_utc: utc(2025, 12, 24, 18, 2, 0)?,
        },
        &inspector,
    )?;
    let token =
        custodian.mark_returns_touched("att-ovf-1", utc(2025, 12, 24, 18, 3, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&custodian, &token, &data_dir)?;
    let report_path = write_clean_report(&temp, "ovf_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "OVERFLOW_PANEL".to_owned(),
            attempt_id: "att-ovf-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 18, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert_eq!(proof.snapshot().i128_overflow_count(), 2);

    let res = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("ovf.json"),
            summary: "Overflow integrity failure".to_owned(),
            now_utc: utc(2025, 12, 24, 18, 5, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        res,
        Err(CustodianError::RuntimeIntegrityBreach {
            invariant,
            ..
        }) if invariant == "ZERO_I128_OVERFLOW"
    ));
    assert!(matches!(
        custodian.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn repair4_scoped_path_auditor_blocks_2026_holdout_and_out_of_root_triggers_hold() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("repair4_path_auditor")?;
    let inspector = LocalProcessInspector::new("test-path-auditor");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);

    let allowed_dir = temp.path().join("allowed_k2");
    let outside_dir = temp.path().join("outside_secret");
    fs::create_dir_all(&allowed_dir)?;
    fs::create_dir_all(&outside_dir)?;
    let clean_file = allowed_dir.join("k2_2021.csv");
    let outside_file = outside_dir.join("unscoped.csv");
    fs::write(&clean_file, b"clean_data\n")?;
    fs::write(&outside_file, b"outside_data\n")?;

    let mut auditor = ScopedPathAuditor::new(vec![allowed_dir.clone()])?;
    let bytes = auditor.read_bytes(&clean_file)?;
    assert_eq!(bytes, b"clean_data\n");
    assert_eq!(auditor.opened_files().len(), 1);
    assert_eq!(auditor.sealed_or_holdout_paths_touched(), 0);

    // Synthetic non-existent forbidden paths (never creating real holdout data).
    let fake_sealed_2026 = allowed_dir.join("sealed_2026").join("never_touch.parquet");
    let fake_holdout = allowed_dir.join("holdout_dir").join("never_touch.csv");
    let fake_2026 = allowed_dir.join("bars_2026_01.csv");
    assert!(matches!(
        auditor.audit_path(&fake_sealed_2026),
        Err(CustodianError::SealedPathBlocked { .. })
    ));
    assert!(matches!(
        auditor.audit_path(&fake_holdout),
        Err(CustodianError::SealedPathBlocked { .. })
    ));
    assert!(matches!(
        auditor.read_bytes(&fake_2026),
        Err(CustodianError::SealedPathBlocked { .. })
    ));
    assert!(matches!(
        auditor.read_bytes(&outside_file),
        Err(CustodianError::SealedPathBlocked { .. })
    ));
    assert_eq!(auditor.sealed_or_holdout_paths_touched(), 4);

    // Feed auditor into MeasuredRuntimeProof -> settlement MUST abort to AbortedForensicHold!
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;
    let cfg = make_config(&temp, "THERMO_V7", "PATH_PANEL", "ledger", &inspector);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-path-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_path"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 19, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 19, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-path-auditor-entropy-55555".to_owned(),
            now_utc: utc(2025, 12, 24, 19, 2, 0)?,
        },
        &inspector,
    )?;
    let token =
        custodian.mark_returns_touched("att-path-1", utc(2025, 12, 24, 19, 3, 0)?, &inspector)?;

    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "path_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "PATH_PANEL".to_owned(),
            attempt_id: "att-path-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 19, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert_eq!(proof.snapshot().sealed_or_holdout_paths_touched(), 4);

    let res = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("path_blocked.json"),
            summary: "Sealed path violation".to_owned(),
            now_utc: utc(2025, 12, 24, 19, 5, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        res,
        Err(CustodianError::RuntimeIntegrityBreach {
            invariant,
            ..
        }) if invariant == "ZERO_SEALED_OR_HOLDOUT_PATHS_TOUCHED"
    ));
    assert!(matches!(
        custodian.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn repair4_date_2026_rejected_at_seal_read_and_settlement() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("repair4_date_ceiling")?;
    let inspector = LocalProcessInspector::new("test-date-2026");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let f = data_dir.join("bars.csv");
    // Innocent-looking filename containing a forbidden 2026-01-02 row inside the file bytes.
    fs::write(
        &f,
        b"date,root,ret\n2025-12-31,CL,0.001\n2026-01-02,CL,0.002\n",
    )?;

    // 1. Seal with >= 2026-01-01 fails closed immediately.
    let cfg = make_config(&temp, "THERMO_V7", "DATE_PANEL", "ledger", &inspector);
    let seal_2026 = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-2026-seal".to_owned(),
            prereg_sha256: dummy_sha("prereg_2026"),
            data_domain: k3_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: utc(2026, 1, 1, 0, 0, 0)?,
            now_utc: utc(2025, 12, 24, 20, 0, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        seal_2026,
        Err(CustodianError::DateCeilingViolation { .. })
    ));

    // 2. Valid pre-2026 seal, then open_forward_returns scans actual file bytes and rejects 2026-01-02!
    let scope_max = utc(2025, 12, 31, 23, 59, 59)?;
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-2025-ok".to_owned(),
            prereg_sha256: dummy_sha("prereg_2025_ok"),
            data_domain: k3_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 20, 1, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 20, 2, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-date-2026-entropy-22222222".to_owned(),
            now_utc: utc(2025, 12, 24, 20, 3, 0)?,
        },
        &inspector,
    )?;
    let token =
        custodian.mark_returns_touched("att-2025-ok", utc(2025, 12, 24, 20, 4, 0)?, &inspector)?;

    let mut auditor = ScopedPathAuditor::new(vec![data_dir])?;
    let read_2026 = custodian.open_forward_returns(&token, &mut auditor, &f);
    assert!(matches!(
        read_2026,
        Err(CustodianError::DateCeilingViolation { .. })
    ));
    assert_eq!(auditor.date_ceiling_breaches_observed(), 1);

    // 3. Even if caller passes a forged pre-2026 max_date_observed_utc into proof harness after
    //    the file scan caught 2026-01-02, date_ceiling_ok MUST remain false -> AbortedForensicHold!
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "date_ceiling_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "DATE_PANEL".to_owned(),
            attempt_id: "att-2025-ok".to_owned(),
            trading_days_evaluated: 100,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2025, 12, 31, 0, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 20, 5, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(!proof.snapshot().date_ceiling_ok());

    let res = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("date_2026.json"),
            summary: "Date ceiling breach".to_owned(),
            now_utc: utc(2025, 12, 24, 20, 6, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        res,
        Err(CustodianError::RuntimeIntegrityBreach {
            invariant,
            ..
        }) if invariant == "DATE_CEILING_LE_2025_12_31"
    ));
    assert!(matches!(
        custodian.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn repair5_forensic_incident_manifest_verifies_exe_git_head_sources_ledgers_and_fallback()
-> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("repair5_manifest")?;
    let inspector = LocalProcessInspector::new("test-manifest");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "INCIDENT_PANEL", "ledger", &inspector);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-inc-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_inc"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 21, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = custodian.register_all_candidates_pre_return(
        &clean_candidates(),
        utc(2025, 12, 24, 21, 1, 0)?,
        &inspector,
    )?;
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-incident-manifest-entropy-3333".to_owned(),
            now_utc: utc(2025, 12, 24, 21, 2, 0)?,
        },
        &inspector,
    )?;
    let token =
        custodian.mark_returns_touched("att-inc-1", utc(2025, 12, 24, 21, 3, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&custodian, &token, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "inc_report.md")?;

    // Trigger NAV conservation breach to exercise automatic Repair #5 forensic archival.
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "INCIDENT_PANEL".to_owned(),
            attempt_id: "att-inc-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 1e-4,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 21, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;

    let res = custodian.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("nav_breach.json"),
            summary: "NAV conservation failure".to_owned(),
            now_utc: utc(2025, 12, 24, 21, 5, 0)?,
        },
        &inspector,
    );
    let manifest_path = match res {
        Err(CustodianError::RuntimeIntegrityBreach {
            invariant,
            manifest_path,
            ..
        }) => {
            assert_eq!(invariant, "NAV_CONSERVATION");
            manifest_path
        }
        other => return Err(format!("expected RuntimeIntegrityBreach, got {:?}", other).into()),
    };

    let manifest: IncidentManifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    manifest.verify_integrity()?;
    assert_eq!(manifest.incident_kind, IncidentKind::AbortedForensicHold);

    let (exe_sha, _) = sha256_file(&std::env::current_exe()?)?;
    assert_eq!(manifest.current_exe_sha256, exe_sha);
    assert_eq!(manifest.git_head.len(), 40);
    assert!(
        manifest
            .git_head
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    // Verify crates/**/*.rs hashes match on-disk files.
    let lib_entry = manifest
        .source_files
        .iter()
        .find(|f| f.relative_or_label == "crates/thermo-custodian/src/lib.rs")
        .ok_or("missing crates/thermo-custodian/src/lib.rs in incident manifest")?;
    let (actual_lib_sha, _) = sha256_file(&workspace_root().join(&lib_entry.relative_or_label))?;
    assert_eq!(lib_entry.sha256, actual_lib_sha);

    // Verify all 4 ledger/anchor files were hashed inside the incident manifest.
    let ledger_labels: Vec<&str> = manifest
        .ledger_files
        .iter()
        .map(|f| f.relative_or_label.as_str())
        .collect();
    assert_eq!(
        ledger_labels,
        vec![
            "attempt_history.anchor.json",
            "attempt_history.jsonl",
            "custodian_state.json",
            "trials_v7.jsonl"
        ]
    );

    // Verify attempt_history.jsonl recorded the manifest SHA-256 on AbortedForensicHold.
    let history = AttemptHistoryLedger::new(cfg.attempt_history_path())?;
    let entries = history.verify_and_read_all()?;
    let last = entries.last().ok_or("expected non-empty attempt_history")?;
    assert_eq!(
        last.event_kind,
        AttemptHistoryEventKind::AbortedForensicHold
    );
    assert_eq!(
        last.incident_manifest_sha256.as_deref(),
        Some(manifest.manifest_sha256.as_str())
    );

    // Verify non-git directory yields deterministic UNBORN_OR_UNAVAILABLE fallback.
    let non_git = temp.path().join("not_a_git_repo");
    fs::create_dir_all(&non_git)?;
    assert_eq!(resolve_git_head(&non_git), GIT_HEAD_UNBORN_OR_UNAVAILABLE);
    Ok(())
}

#[test]
fn repair6_pre_return_batch_registration_enforces_bounds_and_blocks_post_return_c2() -> TestResult {
    let temp = TempTestDir::new("repair6_batch_reg")?;
    let inspector = LocalProcessInspector::new("test-repair6");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "BATCH_PANEL", "ledger", &inspector);
    let mut custodian = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-batch-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_batch"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 22, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;

    // Unregistered arm_single_evaluation and mark_returns_touched MUST fail closed!
    assert!(matches!(
        custodian.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-before-reg-1234567890".to_owned(),
                now_utc: utc(2025, 12, 24, 22, 0, 10)?,
            },
            &inspector,
        ),
        Err(CustodianError::CandidatesNotRegistered { .. })
    ));
    assert!(matches!(
        custodian.mark_returns_touched("att-batch-1", utc(2025, 12, 24, 22, 0, 20)?, &inspector),
        Err(CustodianError::CandidatesNotRegistered { .. })
    ));

    // 0 candidates rejected.
    assert!(matches!(
        custodian.register_all_candidates_pre_return(&[], utc(2025, 12, 24, 22, 1, 0)?, &inspector),
        Err(CustodianError::InvalidCandidateBatch { .. })
    ));

    // 3 candidates (> 2) rejected.
    let mut three = clean_candidates();
    three.push(CandidateSpec {
        candidate_id: "C3_FORBIDDEN".to_owned(),
        role: CandidateRole::NestedChallenger,
        spec_sha256: dummy_sha("spec_c3"),
        description: "Third candidate exceeds 2-candidate cap".to_owned(),
    });
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &three,
            utc(2025, 12, 24, 22, 1, 10)?,
            &inspector,
        ),
        Err(CustodianError::InvalidCandidateBatch { .. })
    ));

    // 2 Primary candidates rejected.
    let two_primaries = vec![
        clean_candidates()[0].clone(),
        CandidateSpec {
            candidate_id: "C2_SECOND_PRIMARY".to_owned(),
            role: CandidateRole::Primary,
            spec_sha256: dummy_sha("spec_c2_primary"),
            description: "Invalid second primary".to_owned(),
        },
    ];
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &two_primaries,
            utc(2025, 12, 24, 22, 1, 20)?,
            &inspector,
        ),
        Err(CustodianError::InvalidCandidateBatch { .. })
    ));

    // 1 NestedChallenger without Primary rejected.
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &clean_candidates()[1..2],
            utc(2025, 12, 24, 22, 1, 30)?,
            &inspector,
        ),
        Err(CustodianError::InvalidCandidateBatch { .. })
    ));

    // Duplicate candidate_id rejected.
    let dup_ids = vec![
        clean_candidates()[0].clone(),
        CandidateSpec {
            candidate_id: "C1_PRIMARY_RV".to_owned(),
            role: CandidateRole::NestedChallenger,
            spec_sha256: dummy_sha("spec_dup"),
            description: "Duplicate ID".to_owned(),
        },
    ];
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &dup_ids,
            utc(2025, 12, 24, 22, 1, 40)?,
            &inspector,
        ),
        Err(CustodianError::InvalidCandidateBatch { .. })
    ));

    // Dynamically built forbidden G6 token inside description rejected.
    let dynamic_g6_token = ["[", "G6", "_APPROVED", "]"].concat();
    let bad_token_cand = vec![CandidateSpec {
        candidate_id: "C1_BAD_TOKEN".to_owned(),
        role: CandidateRole::Primary,
        spec_sha256: dummy_sha("spec_bad_token"),
        description: format!("contains forbidden {dynamic_g6_token}"),
    }];
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &bad_token_cand,
            utc(2025, 12, 24, 22, 1, 50)?,
            &inspector,
        ),
        Err(CustodianError::SealedPathBlocked { .. })
    ));

    // Register valid Primary C1 pre-return (locks registration).
    let entries = custodian.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 22, 2, 0)?,
        &inspector,
    )?;
    assert_eq!(entries.len(), 1);
    let trials = TrialsLedger::new(cfg.trials_ledger_path())?;
    assert_eq!(trials.verify_and_read_all()?.len(), 1);

    // Late registration of C2 after lock (even before returns) MUST fail closed!
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &clean_candidates()[1..2],
            utc(2025, 12, 24, 22, 2, 30)?,
            &inspector,
        ),
        Err(CustodianError::PostReturnRegistrationDenied { .. })
    ));

    // Arm and mark_returns_touched, then attempt post-return C2 registration -> MUST fail closed!
    custodian.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-batch-reg-entropy-44444444".to_owned(),
            now_utc: utc(2025, 12, 24, 22, 3, 0)?,
        },
        &inspector,
    )?;
    let _token =
        custodian.mark_returns_touched("att-batch-1", utc(2025, 12, 24, 22, 4, 0)?, &inspector)?;
    assert!(matches!(
        custodian.register_all_candidates_pre_return(
            &clean_candidates()[1..2],
            utc(2025, 12, 24, 22, 5, 0)?,
            &inspector,
        ),
        Err(CustodianError::PostReturnRegistrationDenied { .. })
    ));
    Ok(())
}

#[test]
fn repair1_and_4_integrity_breaches_admm_missing_report_nan_and_proof_mismatch_trigger_hold()
-> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("integrity_breach_matrix")?;
    let inspector = LocalProcessInspector::new("test-matrix");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let acc = CheckedFixedPointAccumulator::new(0);
    let valid_report = write_clean_report(&temp, "valid_matrix.md")?;

    // Case A: ADMM residual > 1e-11 -> AbortedForensicHold
    {
        let cfg = make_config(&temp, "THERMO_V7", "MATRIX_ADMM", "ledger_admm", &inspector);
        let mut cust = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: "att-admm".to_owned(),
                prereg_sha256: dummy_sha("p_admm"),
                data_domain: isolated_domain("matrix_admm", "2021-12-31"),
                thresholds: EconomicThresholds::default_v7_k2(),
                scope_max_date_utc: scope_max,
                now_utc: utc(2025, 12, 24, 1, 0, 0)?,
            },
            &mock_host,
            &inspector,
        )?;
        let _ = cust.register_all_candidates_pre_return(
            &clean_candidates()[..1],
            utc(2025, 12, 24, 1, 1, 0)?,
            &inspector,
        )?;
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-matrix-admm-1234567890".to_owned(),
                now_utc: utc(2025, 12, 24, 1, 2, 0)?,
            },
            &inspector,
        )?;
        let tok = cust.mark_returns_touched("att-admm", utc(2025, 12, 24, 1, 3, 0)?, &inspector)?;
        let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
        let proof = RuntimeProbeHarness::measure_and_seal(
            &ProbeMeasurementInput {
                program_id: "THERMO_V7".to_owned(),
                panel_id: "MATRIX_ADMM".to_owned(),
                attempt_id: "att-admm".to_owned(),
                trading_days_evaluated: 500,
                max_daily_nav_conservation_error: 0.0,
                nav_tolerance: 1e-10,
                admm_max_residual: Some(5e-10),
                admm_tolerance: Some(1e-11),
                max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
                scope_max_date_utc: scope_max,
                report_artifact_path: valid_report.clone(),
                measured_utc: utc(2025, 12, 24, 1, 4, 0)?,
            },
            &auditor,
            &acc,
            &mock_host,
        )?;
        let err = cust.settle_evaluation(
            tok,
            &proof,
            &clean_economics(),
            &EconomicThresholds::default_v7_k2(),
            &SettleRequest {
                receipt_out_path: temp.path().join("receipts").join("admm.json"),
                summary: "ADMM breach".to_owned(),
                now_utc: utc(2025, 12, 24, 1, 5, 0)?,
            },
            &inspector,
        );
        assert!(matches!(
            err,
            Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "ADMM_RESIDUAL"
        ));
        assert!(matches!(
            cust.phase(),
            CustodianPhase::AbortedForensicHold { .. }
        ));
    }

    // Case B: Missing report artifact -> AbortedForensicHold
    {
        let cfg = make_config(
            &temp,
            "THERMO_V7",
            "MATRIX_REPORT",
            "ledger_rep",
            &inspector,
        );
        let mut cust = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: "att-rep".to_owned(),
                prereg_sha256: dummy_sha("p_rep"),
                data_domain: isolated_domain("matrix_rep", "2021-12-31"),
                thresholds: EconomicThresholds::default_v7_k2(),
                scope_max_date_utc: scope_max,
                now_utc: utc(2025, 12, 24, 2, 0, 0)?,
            },
            &mock_host,
            &inspector,
        )?;
        let _ = cust.register_all_candidates_pre_return(
            &clean_candidates()[..1],
            utc(2025, 12, 24, 2, 1, 0)?,
            &inspector,
        )?;
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-matrix-report-12345678".to_owned(),
                now_utc: utc(2025, 12, 24, 2, 2, 0)?,
            },
            &inspector,
        )?;
        let tok = cust.mark_returns_touched("att-rep", utc(2025, 12, 24, 2, 3, 0)?, &inspector)?;
        let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
        let proof = RuntimeProbeHarness::measure_and_seal(
            &ProbeMeasurementInput {
                program_id: "THERMO_V7".to_owned(),
                panel_id: "MATRIX_REPORT".to_owned(),
                attempt_id: "att-rep".to_owned(),
                trading_days_evaluated: 500,
                max_daily_nav_conservation_error: 0.0,
                nav_tolerance: 1e-10,
                admm_max_residual: Some(0.0),
                admm_tolerance: Some(1e-11),
                max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
                scope_max_date_utc: scope_max,
                report_artifact_path: temp.path().join("reports").join("does_not_exist.md"),
                measured_utc: utc(2025, 12, 24, 2, 4, 0)?,
            },
            &auditor,
            &acc,
            &mock_host,
        )?;
        let err = cust.settle_evaluation(
            tok,
            &proof,
            &clean_economics(),
            &EconomicThresholds::default_v7_k2(),
            &SettleRequest {
                receipt_out_path: temp.path().join("receipts").join("rep.json"),
                summary: "Missing report".to_owned(),
                now_utc: utc(2025, 12, 24, 2, 5, 0)?,
            },
            &inspector,
        );
        assert!(matches!(
            err,
            Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "REPORT_ARTIFACT_SHA256_VALID"
        ));
    }

    // Case C: Non-finite NaN economic metric -> AbortedForensicHold (numerical integrity failure)
    {
        let cfg = make_config(&temp, "THERMO_V7", "MATRIX_NAN", "ledger_nan", &inspector);
        let mut cust = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: "att-nan".to_owned(),
                prereg_sha256: dummy_sha("p_nan"),
                data_domain: isolated_domain("matrix_nan", "2021-12-31"),
                thresholds: EconomicThresholds::default_v7_k2(),
                scope_max_date_utc: scope_max,
                now_utc: utc(2025, 12, 24, 3, 0, 0)?,
            },
            &mock_host,
            &inspector,
        )?;
        let _ = cust.register_all_candidates_pre_return(
            &clean_candidates()[..1],
            utc(2025, 12, 24, 3, 1, 0)?,
            &inspector,
        )?;
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-matrix-nan-12345678901".to_owned(),
                now_utc: utc(2025, 12, 24, 3, 2, 0)?,
            },
            &inspector,
        )?;
        let tok = cust.mark_returns_touched("att-nan", utc(2025, 12, 24, 3, 3, 0)?, &inspector)?;
        let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
        let proof = RuntimeProbeHarness::measure_and_seal(
            &ProbeMeasurementInput {
                program_id: "THERMO_V7".to_owned(),
                panel_id: "MATRIX_NAN".to_owned(),
                attempt_id: "att-nan".to_owned(),
                trading_days_evaluated: 500,
                max_daily_nav_conservation_error: 0.0,
                nav_tolerance: 1e-10,
                admm_max_residual: Some(0.0),
                admm_tolerance: Some(1e-11),
                max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
                scope_max_date_utc: scope_max,
                report_artifact_path: valid_report.clone(),
                measured_utc: utc(2025, 12, 24, 3, 4, 0)?,
            },
            &auditor,
            &acc,
            &mock_host,
        )?;
        let mut nan_econ = clean_economics();
        nan_econ.net_sharpe = f64::NAN;
        let err = cust.settle_evaluation(
            tok,
            &proof,
            &nan_econ,
            &EconomicThresholds::default_v7_k2(),
            &SettleRequest {
                receipt_out_path: temp.path().join("receipts").join("nan.json"),
                summary: "NaN metric".to_owned(),
                now_utc: utc(2025, 12, 24, 3, 5, 0)?,
            },
            &inspector,
        );
        assert!(matches!(
            err,
            Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "FINITE_METRICS"
        ));
    }

    // Case D: Proof minted for different attempt_id -> PROOF_IDENTITY_MATCH AbortedForensicHold
    {
        let cfg = make_config(
            &temp,
            "THERMO_V7",
            "MATRIX_PROOF",
            "ledger_proof",
            &inspector,
        );
        let mut cust = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: "att-real".to_owned(),
                prereg_sha256: dummy_sha("p_proof"),
                data_domain: isolated_domain("matrix_proof", "2021-12-31"),
                thresholds: EconomicThresholds::default_v7_k2(),
                scope_max_date_utc: scope_max,
                now_utc: utc(2025, 12, 24, 4, 0, 0)?,
            },
            &mock_host,
            &inspector,
        )?;
        let _ = cust.register_all_candidates_pre_return(
            &clean_candidates()[..1],
            utc(2025, 12, 24, 4, 1, 0)?,
            &inspector,
        )?;
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-matrix-proof-123456789".to_owned(),
                now_utc: utc(2025, 12, 24, 4, 2, 0)?,
            },
            &inspector,
        )?;
        let tok = cust.mark_returns_touched("att-real", utc(2025, 12, 24, 4, 3, 0)?, &inspector)?;
        let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
        let wrong_proof = RuntimeProbeHarness::measure_and_seal(
            &ProbeMeasurementInput {
                program_id: "THERMO_V7".to_owned(),
                panel_id: "MATRIX_PROOF".to_owned(),
                attempt_id: "att-forged-other".to_owned(),
                trading_days_evaluated: 500,
                max_daily_nav_conservation_error: 0.0,
                nav_tolerance: 1e-10,
                admm_max_residual: Some(0.0),
                admm_tolerance: Some(1e-11),
                max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
                scope_max_date_utc: scope_max,
                report_artifact_path: valid_report,
                measured_utc: utc(2025, 12, 24, 4, 4, 0)?,
            },
            &auditor,
            &acc,
            &mock_host,
        )?;
        let err = cust.settle_evaluation(
            tok,
            &wrong_proof,
            &clean_economics(),
            &EconomicThresholds::default_v7_k2(),
            &SettleRequest {
                receipt_out_path: temp.path().join("receipts").join("proof.json"),
                summary: "Mismatched proof".to_owned(),
                now_utc: utc(2025, 12, 24, 4, 5, 0)?,
            },
            &inspector,
        );
        assert!(matches!(
            err,
            Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "PROOF_IDENTITY_MATCH"
        ));
    }
    Ok(())
}

#[test]
fn terminal_forensic_hold_is_absorbing_and_nonce_duplicate_arm_aborts() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("absorbing_hold_nonce")?;
    let inspector = LocalProcessInspector::new("test-hold-nonce");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "HOLD_PANEL", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-hold-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_hold"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 5, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 5, 1, 0)?,
        &inspector,
    )?;

    // Short nonce (< 16 chars) rejected without aborting.
    assert!(matches!(
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "too-short".to_owned(),
                now_utc: utc(2025, 12, 24, 5, 1, 30)?,
            },
            &inspector,
        ),
        Err(CustodianError::NonceViolation { .. })
    ));

    // Valid arm succeeds.
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-valid-long-entropy-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 5, 2, 0)?,
        },
        &inspector,
    )?;

    // Duplicate arm transitions immediately to terminal AbortedForensicHold!
    assert!(matches!(
        cust.arm_single_evaluation(
            &ArmRequest {
                one_shot_nonce: "nonce-second-attempt-9999999999".to_owned(),
                now_utc: utc(2025, 12, 24, 5, 3, 0)?,
            },
            &inspector,
        ),
        Err(CustodianError::NonceViolation { .. })
    ));

    let first_id = match cust.phase() {
        CustodianPhase::AbortedForensicHold { incident_id, .. } => incident_id.clone(),
        other => return Err(format!("expected AbortedForensicHold, got {other:?}").into()),
    };

    // Subsequent actions MUST fail with ForensicHoldActive, and second abort preserves original incident_id!
    assert!(matches!(
        cust.mark_returns_touched("att-hold-1", utc(2025, 12, 24, 5, 4, 0)?, &inspector),
        Err(CustodianError::ForensicHoldActive { .. })
    ));
    let second_abort = cust.abort_to_forensic_hold(
        "attempted overwrite".to_owned(),
        false,
        utc(2025, 12, 24, 5, 5, 0)?,
        &inspector,
    )?;
    assert_eq!(second_abort.manifest.incident_id, first_id);
    Ok(())
}

#[test]
fn state_and_trials_ledger_tamper_detection_fails_closed() -> TestResult {
    let temp = TempTestDir::new("state_trials_tamper")?;
    let inspector = LocalProcessInspector::new("test-state-tamper");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "STATE_TAMPER", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-st-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_st"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 6, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates(),
        utc(2025, 12, 24, 6, 1, 0)?,
        &inspector,
    )?;

    // Tamper custodian_state.json -> HashMismatch on load!
    let state_path = cfg.custodian_state_path();
    let orig_state = fs::read_to_string(&state_path)?;
    let tampered_state = orig_state.replace(
        "\"candidates_registration_locked\": true",
        "\"candidates_registration_locked\": false",
    );
    assert_ne!(tampered_state, orig_state);
    fs::write(&state_path, &tampered_state)?;
    assert!(matches!(
        PreregCustodian::load_for_audit(cfg.clone()),
        Err(CustodianError::HashMismatch { .. })
    ));
    // Restore state, tamper trials_v7.jsonl -> TrialsLedgerTampered on load!
    fs::write(&state_path, &orig_state)?;
    let trials_path = cfg.trials_ledger_path();
    let orig_trials = fs::read_to_string(&trials_path)?;
    let tampered_trials = orig_trials.replace("C1_PRIMARY_RV", "C1_MUTATED_RV");
    fs::write(&trials_path, &tampered_trials)?;
    assert!(matches!(
        PreregCustodian::load_for_audit(cfg),
        Err(CustodianError::TrialsLedgerTampered { line: 1, .. })
    ));
    Ok(())
}

#[test]
fn settled_receipt_verify_integrity_catches_digest_verdict_and_snapshot_tampering() -> TestResult {
    let temp = TempTestDir::new("receipt_verify")?;
    let inspector = LocalProcessInspector::new("test-receipt-verify");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "RECEIPT_PANEL", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-rcpt-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_rcpt"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 7, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 7, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-receipt-verify-1234567890".to_owned(),
            now_utc: utc(2025, 12, 24, 7, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-rcpt-1", utc(2025, 12, 24, 7, 3, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "receipt_verify_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "RECEIPT_PANEL".to_owned(),
            attempt_id: "att-rcpt-1".to_owned(),
            trading_days_evaluated: 1200,
            max_daily_nav_conservation_error: 1e-13,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(1e-12),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 7, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;

    // Exercise read-only RuntimeIntegritySnapshot getters.
    let snap = proof.snapshot();
    assert_eq!(snap.trading_days_evaluated(), 1200);
    assert!(snap.nav_conservation_ok());
    assert!(snap.admm_residual_ok());
    assert!(snap.date_ceiling_ok());
    assert_eq!(snap.sealed_or_holdout_paths_touched(), 0);
    assert_eq!(snap.opened_file_count(), 1);
    assert_eq!(snap.active_child_processes(), 0);
    assert_eq!(snap.probe_kind(), MOCK_HOST_PROBE_KIND);
    assert!(snap.require_production_probe().is_err());
    assert_eq!(snap.i128_overflow_count(), 0);
    assert_eq!(snap.report_artifact_sha256().len(), 64);

    let receipt_path = temp.path().join("receipts").join("verified_pass.json");
    let receipt = cust.settle_evaluation(
        tok,
        &proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: receipt_path.clone(),
            summary: "Verified clean pass".to_owned(),
            now_utc: utc(2025, 12, 24, 7, 5, 0)?,
        },
        &inspector,
    )?;
    receipt.verify_integrity()?;

    // Reload from disk and verify intact.
    let raw_json = fs::read_to_string(&receipt_path)?;
    let reloaded: SettledReceipt = serde_json::from_str(&raw_json)?;
    reloaded.verify_integrity()?;

    // Tamper A: alter summary without updating receipt_sha256 -> HashMismatch.
    let mut bad_digest = reloaded.clone();
    bad_digest.summary = "Tampered summary".to_owned();
    assert!(matches!(
        bad_digest.verify_integrity(),
        Err(CustodianError::HashMismatch { .. })
    ));

    // Tamper B: forge dirty runtime_integrity via JSON + recompute both proof & receipt digests ->
    // verify_integrity MUST still reject because runtime_integrity.check_all_clean() fails!
    let mut val: serde_json::Value = serde_json::from_str(&raw_json)?;
    if let Some(obj) = val
        .get_mut("runtime_integrity")
        .and_then(|v| v.as_object_mut())
    {
        obj.insert("i128_overflow_count".to_owned(), serde_json::json!(1));
    }
    let mut forged_snap: SettledReceipt = serde_json::from_value(val)?;
    forged_snap.runtime_proof_sha256 =
        thermo_custodian::canonical::canonical_sha256(&forged_snap.runtime_integrity)?;
    forged_snap.receipt_sha256 = forged_snap.compute_receipt_sha256()?;
    assert!(matches!(
        forged_snap.verify_integrity(),
        Err(CustodianError::ContractValidation { field, .. })
            if field == "settled_receipt.runtime_integrity"
    ));

    // Tamper C: flip verdict without changing economics + recompute receipt_sha256 ->
    // verify_integrity MUST reject verdict parity mismatch!
    let mut forged_verdict = reloaded;
    forged_verdict.verdict = EconomicVerdict::Fail;
    forged_verdict.receipt_sha256 = forged_verdict.compute_receipt_sha256()?;
    assert!(matches!(
        forged_verdict.verify_integrity(),
        Err(CustodianError::ContractValidation { field, .. })
            if field == "settled_receipt.verdict"
    ));
    Ok(())
}

#[test]
fn repair5_incident_manifest_includes_target_prefixed_crates_and_records_skipped_forbidden_paths()
-> TestResult {
    let temp = TempTestDir::new("incident_target_and_skipped")?;
    let ws = temp.path().join("synthetic_ws");
    let target_metrics_src = ws.join("crates").join("target_metrics").join("src");
    let nested_build_target = ws.join("crates").join("target_metrics").join("target");
    let demo_src = ws.join("crates").join("demo").join("src");
    fs::create_dir_all(&target_metrics_src)?;
    fs::create_dir_all(&nested_build_target)?;
    fs::create_dir_all(&demo_src)?;

    fs::write(
        ws.join("Cargo.toml"),
        b"[workspace]\nmembers = [\"crates/*\"]\n",
    )?;
    let tm_cargo = ws.join("crates").join("target_metrics").join("Cargo.toml");
    let tm_lib = target_metrics_src.join("lib.rs");
    let nested_build_rs = nested_build_target.join("generated.rs");
    let demo_lib = demo_src.join("lib.rs");
    // Synthetic dummy filename matching forbidden pattern; contains zero real holdout data.
    let forbidden_stub = demo_src.join("year_2026_guard_stub.rs");

    fs::write(&tm_cargo, b"[package]\nname = \"target_metrics\"\n")?;
    fs::write(&tm_lib, b"pub fn metric() -> u32 { 7 }\n")?;
    fs::write(
        &nested_build_rs,
        b"// build artifact inside exact target dir\n",
    )?;
    fs::write(&demo_lib, b"pub fn demo() {}\n")?;
    fs::write(&forbidden_stub, b"// dummy guard fixture\n")?;

    let incident_dir = temp.path().join("incidents");
    let archived = write_incident_manifest(&IncidentArchiveInput {
        incident_id: "FH-TARGET-SKIP-TEST",
        incident_kind: IncidentKind::AbortedForensicHold,
        created_utc: utc(2025, 12, 24, 8, 0, 0)?,
        program_id: "THERMO_V7",
        panel_id: "INCIDENT_WALK_PANEL",
        attempt_id: "att-walk-1",
        reason: "synthetic source walk verification".to_owned().as_str(),
        workspace_root: &ws,
        incident_dir: &incident_dir,
        custodian_state_path: &temp.path().join("none_state.json"),
        trials_ledger_path: &temp.path().join("none_trials.jsonl"),
        attempt_history_path: &temp.path().join("none_history.jsonl"),
    })?;
    archived.manifest.verify_integrity()?;

    let labels: Vec<&str> = archived
        .manifest
        .source_files
        .iter()
        .map(|f| f.relative_or_label.as_str())
        .collect();
    assert!(
        labels.contains(&"crates/target_metrics/Cargo.toml"),
        "expected crates/target_metrics/Cargo.toml in source_files, got {labels:?}"
    );
    assert!(
        labels.contains(&"crates/target_metrics/src/lib.rs"),
        "expected crates/target_metrics/src/lib.rs in source_files, got {labels:?}"
    );
    assert!(
        labels.contains(&"crates/demo/src/lib.rs"),
        "expected crates/demo/src/lib.rs in source_files, got {labels:?}"
    );
    assert!(
        !labels.iter().any(|l| l.contains("generated.rs")),
        "exact target/ build directory should be skipped, got {labels:?}"
    );
    assert!(
        !labels.iter().any(|l| l.contains("year_2026_guard_stub.rs")),
        "forbidden-pattern path must NOT be read or hashed in source_files"
    );

    // Forbidden path MUST be explicitly recorded in skipped_forbidden_paths (never silently dropped).
    assert_eq!(
        archived.manifest.skipped_forbidden_paths,
        vec!["crates/demo/src/year_2026_guard_stub.rs".to_owned()]
    );

    // Mutating skipped_forbidden_paths MUST invalidate manifest_sha256!
    let mut mutated = archived.manifest;
    mutated.skipped_forbidden_paths.clear();
    assert!(matches!(
        mutated.verify_integrity(),
        Err(CustodianError::HashMismatch { .. })
    ));
    Ok(())
}

#[test]
fn p1_1_thresholds_tampering_at_settlement_triggers_forensic_hold_and_incident_manifest()
-> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("p1_1_thresholds_lock")?;
    let inspector = LocalProcessInspector::new("test-p1-1");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7_RV", "P1_1_PANEL", "ledger", &inspector);

    // Non-finite thresholds rejected at seal_or_reseal BEFORE opening custodian.
    let mut bad_seal_thresh = EconomicThresholds::default_v7_k2();
    bad_seal_thresh.min_net_t_stat = f64::NAN;
    assert!(matches!(
        PreregCustodian::seal_or_reseal(
            cfg.clone(),
            &SealRequest {
                attempt_id: "att-bad-thresh".to_owned(),
                prereg_sha256: dummy_sha("prereg_bad_thresh"),
                data_domain: k2_domain(),
                thresholds: bad_seal_thresh,
                scope_max_date_utc: scope_max,
                now_utc: utc(2025, 12, 24, 9, 0, 0)?,
            },
            &mock_host,
            &inspector,
        ),
        Err(CustodianError::NonFiniteValue { .. })
    ));
    assert!(!cfg.custodian_state_path().exists());

    // Seal with locked Rank 1 defaults.
    let locked_thresholds = EconomicThresholds::default_v7_k2();
    let expected_thresh_sha = locked_thresholds.compute_sha256()?;
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-p1-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_p1_1"),
            data_domain: k2_domain(),
            thresholds: locked_thresholds.clone(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 9, 1, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    assert_eq!(cust.record().thresholds, locked_thresholds);
    assert_eq!(cust.record().thresholds_sha256, expected_thresh_sha);

    // Verify attempt_history.jsonl also recorded thresholds and thresholds_sha256.
    let hist = AttemptHistoryLedger::new(cfg.attempt_history_path())?;
    let entries = hist.verify_and_read_all()?;
    assert_eq!(
        entries[0].thresholds_sha256.as_deref(),
        Some(expected_thresh_sha.as_str())
    );
    assert_eq!(entries[0].thresholds.as_ref(), Some(&locked_thresholds));

    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 9, 2, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-1-threshold-lock-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 9, 3, 0)?,
        },
        &inspector,
    )?;
    let token = cust.mark_returns_touched("att-p1-1", utc(2025, 12, 24, 9, 4, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&cust, &token, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1_1_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7_RV".to_owned(),
            panel_id: "P1_1_PANEL".to_owned(),
            attempt_id: "att-p1-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 9, 5, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;

    // Attempt to relax min_net_sharpe from 0.75 -> 0.50 at settlement!
    let mut tampered_thresholds = locked_thresholds;
    tampered_thresholds.min_net_sharpe = 0.50;
    let receipt_path = temp.path().join("receipts").join("tampered_thresh.json");
    let settle_err = cust.settle_evaluation(
        token,
        &proof,
        &clean_economics(),
        &tampered_thresholds,
        &SettleRequest {
            receipt_out_path: receipt_path.clone(),
            summary: "Tampered thresholds attack".to_owned(),
            now_utc: utc(2025, 12, 24, 9, 6, 0)?,
        },
        &inspector,
    );
    let manifest_path = match settle_err {
        Err(CustodianError::ThresholdsMismatch {
            expected_sha256,
            actual_sha256,
            manifest_path,
            ..
        }) => {
            assert_eq!(expected_sha256, expected_thresh_sha);
            assert_ne!(actual_sha256, expected_thresh_sha);
            manifest_path
        }
        other => {
            return Err(format!("expected ThresholdsMismatch, got {other:?}").into());
        }
    };
    assert!(!receipt_path.exists());
    assert!(matches!(
        cust.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    let manifest: IncidentManifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    manifest.verify_integrity()?;
    assert_eq!(manifest.incident_kind, IncidentKind::AbortedForensicHold);
    Ok(())
}

#[test]
fn p1_2_rank1_monthly_turnover_boundary_and_new_typed_gates_with_non_finite_hold() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let thresholds = EconomicThresholds::default_v7_k2();

    // Exact Rank 1 monthly cadence turnover=12.0 PASS vs 14.5 FAIL.
    let mut t_pass = clean_economics();
    t_pass.annualized_turnover = 12.0;
    let ok_12 = t_pass.evaluate(&thresholds)?;
    assert_eq!(ok_12.verdict, EconomicVerdict::Pass);
    assert!(!ok_12.retired);
    assert!(ok_12.next_stage_authorized);

    let mut t_fail = clean_economics();
    t_fail.annualized_turnover = 14.5;
    let fail_14_5 = t_fail.evaluate(&thresholds)?;
    assert_eq!(fail_14_5.verdict, EconomicVerdict::Fail);
    assert!(fail_14_5.retired);
    assert!(!fail_14_5.next_stage_authorized);
    assert!(
        fail_14_5
            .failed_economic_gates
            .iter()
            .any(|g| g.starts_with("TURNOVER"))
    );

    // Boundary checks on all newly typed gates.
    let mut g_net_t = clean_economics();
    g_net_t.net_t_stat = 2.499;
    assert!(
        g_net_t
            .evaluate(&thresholds)?
            .failed_economic_gates
            .iter()
            .any(|g| g.starts_with("NET_T_STAT"))
    );

    let mut g_span_t = clean_economics();
    g_span_t.spanning_t_stat = 1.999;
    assert!(
        g_span_t
            .evaluate(&thresholds)?
            .failed_economic_gates
            .iter()
            .any(|g| g.starts_with("SPANNING_T_STAT"))
    );

    let mut g_monthly = clean_economics();
    g_monthly.worst_monthly_period_loss_frac = 0.0751;
    assert!(
        g_monthly
            .evaluate(&thresholds)?
            .failed_economic_gates
            .iter()
            .any(|g| g.starts_with("MONTHLY_PERIOD_LOSS"))
    );

    let mut g_shadow = clean_economics();
    g_shadow.intramonth_shadow_loss_frac = 0.1201;
    assert!(
        g_shadow
            .evaluate(&thresholds)?
            .failed_economic_gates
            .iter()
            .any(|g| g.starts_with("INTRAMONTH_SHADOW_LOSS"))
    );

    let mut g_gap_ok = clean_economics();
    g_gap_ok.max_single_day_gap_loss_frac = 0.04;
    assert_eq!(
        g_gap_ok.evaluate(&thresholds)?.verdict,
        EconomicVerdict::Pass
    );

    let mut g_gap_fail = clean_economics();
    g_gap_fail.max_single_day_gap_loss_frac = 0.0401;
    assert_eq!(
        g_gap_fail.evaluate(&thresholds)?.verdict,
        EconomicVerdict::Fail
    );

    // Non-finite new typed gate triggers NonFiniteValue -> AbortedForensicHold at settlement.
    let mut nan_shadow = clean_economics();
    nan_shadow.intramonth_shadow_loss_frac = f64::INFINITY;
    assert!(matches!(
        nan_shadow.evaluate(&thresholds),
        Err(CustodianError::NonFiniteValue { field, .. }) if field == "intramonth_shadow_loss_frac"
    ));

    let temp = TempTestDir::new("p1_2_nan_typed_gate")?;
    let inspector = LocalProcessInspector::new("test-p1-2");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7_RV", "P1_2_NAN", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-p1-2-nan".to_owned(),
            prereg_sha256: dummy_sha("prereg_p1_2"),
            data_domain: k2_domain(),
            thresholds: thresholds.clone(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 9, 10, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 9, 11, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-2-nan-typed-gate-12345".to_owned(),
            now_utc: utc(2025, 12, 24, 9, 12, 0)?,
        },
        &inspector,
    )?;
    let tok =
        cust.mark_returns_touched("att-p1-2-nan", utc(2025, 12, 24, 9, 13, 0)?, &inspector)?;
    let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1_2_report.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7_RV".to_owned(),
            panel_id: "P1_2_NAN".to_owned(),
            attempt_id: "att-p1-2-nan".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 9, 14, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    let res = cust.settle_evaluation(
        tok,
        &proof,
        &nan_shadow,
        &thresholds,
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("p1_2_nan.json"),
            summary: "Non-finite shadow loss".to_owned(),
            now_utc: utc(2025, 12, 24, 9, 15, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        res,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "FINITE_METRICS"
    ));
    assert!(matches!(
        cust.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn p1_3_builtin_v6_p0_8_and_custom_domain_overlap_retirement_unbypassable() -> TestResult {
    assert!(BUILTIN_PERMANENT_RETIREMENTS.len() >= 4);
    assert_eq!(
        V6_P0_8_CLOSURE_RECEIPT_FILE,
        "WAVE3A1_V1_FINAL_CLOSURE_RECEIPT.json"
    );
    assert_eq!(
        V6_P0_8_CLOSURE_RECEIPT_SHA256,
        "ca49dd358ae9867a5201f2fcec7dba8311c309c69c8c1ee3c95e6876bd6f5b20"
    );

    let temp = TempTestDir::new("p1_3_p0_8_domain_retire")?;
    let inspector = LocalProcessInspector::new("test-p1-3-p08");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2025 = utc(2025, 12, 31, 23, 59, 59)?;

    // Brand-new empty ledger — ZERO entries on disk — MUST STILL reject every v6 P0-8 domain
    // regardless of renamed program_id, panel_id, casing, or whitespace!
    let p0_8_evasion_domains = [
        (
            " OPRA.PILLAR ",
            "renamed_options_bucket",
            "2018-01-01",
            "2020-12-31",
        ),
        (
            "XNAS.ITCH",
            "renamed_cash_bucket",
            "2015-01-01",
            "2015-01-01",
        ),
        (
            "equs.mini",
            "renamed_etf_bucket",
            "2025-12-31",
            "2025-12-31",
        ),
        ("custom.vendor.a", "US_EQUITIES", "2019-06-01", "2021-06-01"),
        (
            "custom.vendor.b",
            "us_equity_options",
            "2020-03-01",
            "2020-05-01",
        ),
        ("custom.vendor.c", "SPX_SPY_VIX", "2016-01-01", "2017-01-01"),
        (
            "custom.vendor.d",
            " single_name_dispersion ",
            "2022-01-01",
            "2024-12-31",
        ),
    ];

    for (idx, (ds, ac, start, end)) in p0_8_evasion_domains.iter().enumerate() {
        let cfg = make_config(
            &temp,
            &format!("EVADE_PROG_{idx}"),
            &format!("EVADE_PANEL_{idx}"),
            &format!("ledger_p08_{idx}"),
            &inspector,
        );
        let res = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: format!("att-evade-{idx}"),
                prereg_sha256: dummy_sha(&format!("prereg_evade_{idx}")),
                data_domain: DataDomainKey {
                    dataset_id: (*ds).to_owned(),
                    asset_class: (*ac).to_owned(),
                    date_start: (*start).to_owned(),
                    date_end: (*end).to_owned(),
                },
                thresholds: EconomicThresholds::default_v7_k2(),
                scope_max_date_utc: scope_2025,
                now_utc: utc(2025, 12, 24, 10, 0, 0)?,
            },
            &mock_host,
            &inspector,
        );
        match res {
            Err(CustodianError::DomainRetiredResealForbidden { blocked_by, .. }) => {
                assert!(
                    blocked_by.contains(V6_P0_8_CLOSURE_RECEIPT_FILE)
                        && blocked_by.contains(V6_P0_8_CLOSURE_RECEIPT_SHA256),
                    "expected v6 P0-8 receipt provenance in blocked_by, got '{blocked_by}'"
                );
            }
            other => {
                return Err(format!(
                    "expected DomainRetiredResealForbidden for ({ds}, {ac}), got {:?}",
                    other.err()
                )
                .into());
            }
        }
    }

    // Now test custom retired DataDomainKey overlap blocking across renamed program_id/panel_id.
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let cfg_k2 = make_config(
        &temp,
        "PROG_ORIG",
        "PANEL_ORIG_K2",
        "ledger_orig",
        &inspector,
    );
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg_k2,
        &SealRequest {
            attempt_id: "att-orig-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_orig_1"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 10, 10, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 10, 11, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-3-custom-domain-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 10, 12, 0)?,
        },
        &inspector,
    )?;
    let _tok =
        cust.mark_returns_touched("att-orig-1", utc(2025, 12, 24, 10, 13, 0)?, &inspector)?;

    // Evasion A: completely new program_id & panel_id & asset_class, same dataset_id (uppercase),
    // 1-day boundary overlap on 2021-12-31 -> BLOCKED!
    let overlap_same_ds = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "BRAND_NEW_PROG",
            "BRAND_NEW_PANEL_A",
            "ledger_evade_a",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "att-overlap-ds".to_owned(),
            prereg_sha256: dummy_sha("prereg_overlap_ds"),
            data_domain: DataDomainKey {
                dataset_id: "GLBX.MDP3".to_owned(),
                asset_class: "disguised_asset_class".to_owned(),
                date_start: "2021-12-31".to_owned(),
                date_end: "2025-12-31".to_owned(),
            },
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 24, 10, 14, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        overlap_same_ds,
        Err(CustodianError::DomainRetiredResealForbidden { .. })
    ));

    // Evasion B: completely new program_id & panel_id & dataset_id, same asset_class (uppercase),
    // interior date overlap 2015..2016 -> BLOCKED!
    let overlap_same_ac = PreregCustodian::seal_or_reseal(
        make_config(
            &temp,
            "BRAND_NEW_PROG",
            "BRAND_NEW_PANEL_B",
            "ledger_evade_b",
            &inspector,
        ),
        &SealRequest {
            attempt_id: "att-overlap-ac".to_owned(),
            prereg_sha256: dummy_sha("prereg_overlap_ac"),
            data_domain: DataDomainKey {
                dataset_id: "cme.mirror.feed".to_owned(),
                asset_class: "COMMODITY_RATES_FUTURES_OPTIONS".to_owned(),
                date_start: "2015-01-01".to_owned(),
                date_end: "2016-12-31".to_owned(),
            },
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 24, 10, 15, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        overlap_same_ac,
        Err(CustodianError::DomainRetiredResealForbidden { .. })
    ));

    // Strictly disjoint future K3 date range (2022-01-01..2025-12-31) -> ALLOWED!
    let disjoint_k3 = PreregCustodian::seal_or_reseal(
        make_config(&temp, "PROG_ORIG", "PANEL_ORIG_K3", "ledger_k3", &inspector),
        &SealRequest {
            attempt_id: "att-orig-k3".to_owned(),
            prereg_sha256: dummy_sha("prereg_orig_k3"),
            data_domain: k3_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 24, 10, 16, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    assert_eq!(disjoint_k3.phase().variant_name(), "Sealed");
    Ok(())
}

#[test]
fn p1_3_anchored_attempt_history_catches_deletion_truncation_and_anchor_tampering() -> TestResult {
    let temp = TempTestDir::new("p1_3_anchor_tamper")?;
    let inspector = LocalProcessInspector::new("test-p1-3-anchor");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "ANCHOR_PANEL", "ledger_1", &inspector);
    let ledger = AttemptHistoryLedger::new(cfg.attempt_history_path())?;

    // Explicit empty initialization creates anchor(0, GENESIS).
    let init_anchor = ledger.initialize_empty(
        utc(2025, 12, 24, 11, 0, 0)?,
        inspector.self_identity(),
        &inspector,
    )?;
    assert_eq!(init_anchor.entry_count, 0);
    assert_eq!(init_anchor.head_sha256, GENESIS_PREV_SHA256);
    assert!(ledger.anchor_path().is_file());
    assert!(ledger.verify_and_read_all()?.is_empty());

    // Seal + register + arm + touch returns -> 4 anchored entries.
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-anchor-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_anchor"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 11, 1, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 11, 2, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-3-anchor-test-12345678".to_owned(),
            now_utc: utc(2025, 12, 24, 11, 3, 0)?,
        },
        &inspector,
    )?;
    let _tok =
        cust.mark_returns_touched("att-anchor-1", utc(2025, 12, 24, 11, 4, 0)?, &inspector)?;

    // Re-initializing non-empty ledger is denied.
    assert!(matches!(
        ledger.initialize_empty(
            utc(2025, 12, 24, 11, 5, 0)?,
            inspector.self_identity(),
            &inspector,
        ),
        Err(CustodianError::StateTransitionDenied { .. })
    ));

    let orig_jsonl = fs::read_to_string(ledger.path())?;
    let orig_anchor = fs::read_to_string(ledger.anchor_path())?;
    assert_eq!(ledger.verify_and_read_all()?.len(), 4);
    assert_eq!(cust.record().attempt_history_len, 4);

    // Attack 1: Delete attempt_history.jsonl while anchor exists -> MUST FAIL CLOSED (never empty!).
    fs::remove_file(ledger.path())?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));
    let reseal_after_delete = PreregCustodian::seal_or_reseal(
        make_config(&temp, "THERMO_V7", "ANCHOR_PANEL", "ledger_2", &inspector),
        &SealRequest {
            attempt_id: "att-anchor-evade".to_owned(),
            prereg_sha256: dummy_sha("prereg_anchor_evade"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 11, 6, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        reseal_after_delete,
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Attack 2: Truncate last valid line (leaving valid lines 1..3) -> caught by anchor!
    let lines: Vec<&str> = orig_jsonl.lines().collect();
    let truncated_prefix = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]);
    fs::write(ledger.path(), &truncated_prefix)?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Attack 3: Restore full ledger, delete attempt_history.anchor.json -> caught fail-closed!
    fs::write(ledger.path(), &orig_jsonl)?;
    fs::remove_file(ledger.anchor_path())?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Attack 4: Tamper attempt_history.anchor.json -> caught fail-closed!
    let tampered_anchor = orig_anchor.replace("\"entry_count\": 4", "\"entry_count\": 3");
    assert_ne!(tampered_anchor, orig_anchor);
    fs::write(ledger.anchor_path(), &tampered_anchor)?;
    assert!(matches!(
        ledger.verify_and_read_all(),
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Attack 5: Delete BOTH attempt_history.jsonl AND attempt_history.anchor.json ->
    // PreregCustodian::open() catches custodian_state.json anchor inconsistency!
    fs::remove_file(ledger.path())?;
    fs::remove_file(ledger.anchor_path())?;
    assert!(matches!(
        PreregCustodian::open(
            cfg.clone(),
            utc(2025, 12, 24, 11, 7, 0)?,
            &mock_host,
            &inspector,
        ),
        Err(CustodianError::AttemptHistoryTampered { .. })
    ));

    // Restore both files -> PreregCustodian::open() succeeds cleanly!
    fs::write(ledger.path(), &orig_jsonl)?;
    fs::write(ledger.anchor_path(), &orig_anchor)?;
    let reopened =
        PreregCustodian::open(cfg, utc(2025, 12, 24, 11, 8, 0)?, &mock_host, &inspector)?;
    assert_eq!(reopened.record().attempt_history_len, 4);
    Ok(())
}

#[test]
fn p1_4_open_forward_returns_derives_max_date_from_bytes_and_rejects_2026_or_dateless() -> TestResult
{
    let temp = TempTestDir::new("p1_4_file_date_scan")?;
    let inspector = LocalProcessInspector::new("test-p1-4-dates");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("returns_data");
    fs::create_dir_all(&data_dir)?;

    let clean_csv = data_dir.join("k2_monthly_clean.csv");
    fs::write(
        &clean_csv,
        b"date,root,ret\n2010-06-09,CL,0.004\n2021-12-08,OG,-0.002\n",
    )?;
    let hidden_2026 = data_dir.join("innocent_panel_name.csv");
    fs::write(
        &hidden_2026,
        b"date,root,ret\n2021-12-08,CL,0.001\n2026-01-02,CL,0.009\n",
    )?;
    let tz_2026_json = data_dir.join("innocent_tz_payload.json");
    fs::write(
        &tz_2026_json,
        br#"{"rows":[{"ts":"2025-12-31T20:00:00-05:00","ret":0.01}]}"#,
    )?;
    let k3_leak_in_k2 = data_dir.join("innocent_k3_leak.csv");
    fs::write(
        &k3_leak_in_k2,
        b"date,root,ret\n2021-12-08,CL,0.001\n2022-01-12,CL,0.003\n",
    )?;
    let dateless = data_dir.join("innocent_dateless.csv");
    fs::write(&dateless, b"row_id,val\n1,0.01\n2,0.02\n")?;

    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let cfg = make_config(&temp, "THERMO_V7", "P1_4_DATES", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-dates-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_dates"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 12, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 12, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-4-date-scanner-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 12, 2, 0)?,
        },
        &inspector,
    )?;
    let token =
        cust.mark_returns_touched("att-dates-1", utc(2025, 12, 24, 12, 3, 0)?, &inspector)?;

    let mut auditor = ScopedPathAuditor::new(vec![data_dir])?;
    let opened = cust.open_forward_returns(&token, &mut auditor, &clean_csv)?;
    assert_eq!(opened.min_date_observed.to_string(), "2010-06-09");
    assert_eq!(opened.max_date_observed.to_string(), "2021-12-08");
    assert_eq!(opened.date_token_count, 2);
    assert_eq!(auditor.date_ceiling_breaches_observed(), 0);

    // Every sneaky ceiling bypass MUST fail closed with DateCeilingViolation!
    for bad_path in [&hidden_2026, &tz_2026_json, &k3_leak_in_k2, &dateless] {
        let res = cust.open_forward_returns(&token, &mut auditor, bad_path);
        assert!(
            matches!(res, Err(CustodianError::DateCeilingViolation { .. })),
            "expected DateCeilingViolation for {}",
            bad_path.display()
        );
    }
    assert_eq!(auditor.date_ceiling_breaches_observed(), 4);
    Ok(())
}

#[test]
fn p1_4_idempotent_abort_replay_verifies_on_disk_manifest_integrity() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("p1_4_replay_verify")?;
    let inspector = LocalProcessInspector::new("test-p1-4-replay");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "P1_4_REPLAY", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-replay-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_replay"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 13, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;

    let first = cust.abort_to_forensic_hold(
        "original integrity failure".to_owned(),
        false,
        utc(2025, 12, 24, 13, 1, 0)?,
        &inspector,
    )?;
    first.manifest.verify_integrity()?;

    // Clean idempotent replay succeeds.
    let clean_replay = cust.abort_to_forensic_hold(
        "second call".to_owned(),
        false,
        utc(2025, 12, 24, 13, 2, 0)?,
        &inspector,
    )?;
    assert_eq!(
        clean_replay.manifest.incident_id,
        first.manifest.incident_id
    );

    // Tamper A: mutate on-disk manifest without updating manifest_sha256 -> HashMismatch!
    let orig_raw = fs::read_to_string(&first.manifest_path)?;
    let tampered_raw = orig_raw.replace("original integrity failure", "rewritten coverup reason");
    assert_ne!(tampered_raw, orig_raw);
    fs::write(&first.manifest_path, &tampered_raw)?;
    assert!(matches!(
        cust.abort_to_forensic_hold(
            "replay after tamper A".to_owned(),
            false,
            utc(2025, 12, 24, 13, 3, 0)?,
            &inspector,
        ),
        Err(CustodianError::HashMismatch { .. })
    ));

    // Tamper B: mutate on-disk manifest AND recompute manifest_sha256 -> STILL fails closed
    // because it mismatches custodian_state.json's locked incident_manifest_sha256!
    let mut forged_manifest: IncidentManifest = serde_json::from_str(&tampered_raw)?;
    forged_manifest.manifest_sha256 = forged_manifest.compute_manifest_sha256()?;
    forged_manifest.verify_integrity()?;
    fs::write(
        &first.manifest_path,
        serde_json::to_string_pretty(&forged_manifest)?,
    )?;
    assert!(matches!(
        cust.abort_to_forensic_hold(
            "replay after tamper B".to_owned(),
            false,
            utc(2025, 12, 24, 13, 4, 0)?,
            &inspector,
        ),
        Err(CustodianError::HashMismatch { .. })
    ));
    Ok(())
}

#[test]
fn p1_4_probe_kind_enforced_in_preflight_proof_settlement_and_receipt() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    assert!(validate_probe_kind(PRODUCTION_HOST_PROBE_KIND).is_ok());
    assert!(validate_probe_kind(MOCK_HOST_PROBE_KIND).is_ok());
    assert!(matches!(
        validate_probe_kind("SpoofedProbe"),
        Err(("HOST_PROBE_KIND_VALID", _))
    ));
    assert!(matches!(
        validate_probe_kind(""),
        Err(("HOST_PROBE_KIND_VALID", _))
    ));
    assert!(matches!(
        validate_probe_kind(" WindowsHostResourceProbe "),
        Err(("HOST_PROBE_KIND_VALID", _))
    ));

    let temp = TempTestDir::new("p1_4_probe_kind")?;
    let inspector = LocalProcessInspector::new("test-p1-4-probe");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let spoofed =
        MockHostResourceProbe::with_custom_kind(16 * 1024 * 1024 * 1024, "EvilSpoofedProbe");
    let blank_probe = MockHostResourceProbe::with_custom_kind(16 * 1024 * 1024 * 1024, "   ");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_max = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "P1_4_PROBE", "ledger", &inspector);

    // 1. Rogue or blank probe_kind blocked at seal_or_reseal preflight.
    for rogue in [&spoofed, &blank_probe] {
        assert!(matches!(
            PreregCustodian::seal_or_reseal(
                cfg.clone(),
                &SealRequest {
                    attempt_id: "att-rogue".to_owned(),
                    prereg_sha256: dummy_sha("prereg_rogue"),
                    data_domain: k2_domain(),
                    thresholds: EconomicThresholds::default_v7_k2(),
                    scope_max_date_utc: scope_max,
                    now_utc: utc(2025, 12, 24, 14, 0, 0)?,
                },
                rogue,
                &inspector,
            ),
            Err(CustodianError::HostProbeFailed { .. })
        ));
    }

    // 2. Seal cleanly with mock probe, then inject rogue probe into RuntimeProbeHarness ->
    //    check_all_clean() rejects HOST_PROBE_KIND_VALID and settle_evaluation enters AbortedForensicHold!
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-probe-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_probe_1"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::default_v7_k2(),
            scope_max_date_utc: scope_max,
            now_utc: utc(2025, 12, 24, 14, 1, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 14, 2, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1-4-probe-kind-12345678".to_owned(),
            now_utc: utc(2025, 12, 24, 14, 3, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-probe-1", utc(2025, 12, 24, 14, 4, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1_4_probe_report.md")?;

    // Check live Windows probe records WindowsHostResourceProbe.
    let live_probe = WindowsHostResourceProbe::new();
    let live_proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "P1_4_PROBE".to_owned(),
            attempt_id: "att-probe-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path.clone(),
            measured_utc: utc(2025, 12, 24, 14, 5, 0)?,
        },
        &auditor,
        &acc,
        &live_probe,
    )?;
    assert_eq!(
        live_proof.snapshot().probe_kind(),
        PRODUCTION_HOST_PROBE_KIND
    );
    assert!(live_proof.snapshot().require_production_probe().is_ok());
    assert!(live_proof.check_all_clean().is_ok());

    // Rogue probe proof fails check_all_clean and triggers AbortedForensicHold at settlement!
    let spoofed_proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "P1_4_PROBE".to_owned(),
            attempt_id: "att-probe-1".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_max,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 14, 6, 0)?,
        },
        &auditor,
        &acc,
        &spoofed,
    )?;
    assert_eq!(spoofed_proof.snapshot().probe_kind(), "EvilSpoofedProbe");
    assert!(matches!(
        spoofed_proof.check_all_clean(),
        Err(("HOST_PROBE_KIND_VALID", _))
    ));

    let settle_err = cust.settle_evaluation(
        tok,
        &spoofed_proof,
        &clean_economics(),
        &EconomicThresholds::default_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("spoofed_probe.json"),
            summary: "Spoofed host probe".to_owned(),
            now_utc: utc(2025, 12, 24, 14, 7, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        settle_err,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "HOST_PROBE_KIND_VALID"
    ));
    assert!(matches!(
        cust.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn review_fix1_p0_8_alias_separator_folding_append_guard_and_forged_state_block() -> TestResult {
    let temp = TempTestDir::new("fix1_p0_8_aliases")?;
    let inspector = LocalProcessInspector::new("test-fix1-p08");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2025 = utc(2025, 12, 31, 23, 59, 59)?;

    // Every separator-folded / alias variant overlapping 2015..2025 MUST be rejected on empty ledger.
    let alias_cases = [
        ("custom.feed", "us-equities"),
        ("custom.feed", "us equities"),
        ("custom.feed", "us-stocks"),
        ("custom.feed", "us options"),
        ("custom.feed", "spx"),
        ("custom.feed", "spy"),
        ("custom.feed", "vix"),
        ("custom.feed", "dispersion"),
        ("opra", "other_class"),
        ("xnas", "other_class"),
        ("equs", "other_class"),
        ("opra_pillar", "other_class"),
        ("opra-pillar", "other_class"),
        ("custom.feed", "qqq"),
        ("custom.feed", "iwm"),
        ("glbx.mdp3", "es"),
        ("glbx.mdp3", "es.fut"),
        ("glbx.mdp3", "mes_micro"),
        ("glbx.mdp3", "nq/futures"),
        ("glbx.mdp3", "mnq"),
        ("glbx.mdp3", "rty"),
    ];
    for (idx, (ds, ac)) in alias_cases.iter().enumerate() {
        let cfg = make_config(
            &temp,
            &format!("ALIAS_PROG_{idx}"),
            &format!("ALIAS_PANEL_{idx}"),
            &format!("ledger_alias_{idx}"),
            &inspector,
        );
        let res = PreregCustodian::seal_or_reseal(
            cfg,
            &SealRequest {
                attempt_id: format!("att-alias-{idx}"),
                prereg_sha256: dummy_sha(&format!("p_alias_{idx}")),
                data_domain: DataDomainKey {
                    dataset_id: (*ds).to_owned(),
                    asset_class: (*ac).to_owned(),
                    date_start: "2018-01-01".to_owned(),
                    date_end: "2020-12-31".to_owned(),
                },
                thresholds: EconomicThresholds::locked_v7_k2(),
                scope_max_date_utc: scope_2025,
                now_utc: utc(2025, 12, 24, 15, 0, 0)?,
            },
            &mock_host,
            &inspector,
        );
        assert!(
            matches!(
                res,
                Err(CustodianError::DomainRetiredResealForbidden { .. })
            ),
            "expected P0-8 alias rejection for ({ds}, {ac}), got {:?}",
            res.err()
        );
    }

    // Legitimate domains containing 'rates'/'futures'/'treasury' must NOT false-trigger token 'es'.
    let legit_treasury = DataDomainKey::new(
        "glbx.mdp3",
        "us_treasury_futures_rates",
        "2010-06-06",
        "2021-12-31",
    )?;
    thermo_custodian::check_builtin_permanent_retirements(&legit_treasury)?;

    // AttemptHistoryLedger::append_event directly rejects Seal / ReturnsTouched on P0-8 alias.
    let direct_ledger = AttemptHistoryLedger::new(temp.path().join("direct_p08.jsonl"))?;
    let p08_domain = DataDomainKey::new("opra-pillar", "us-equities", "2020-01-01", "2021-12-31")?;
    for kind in [
        AttemptHistoryEventKind::Seal,
        AttemptHistoryEventKind::ReturnsTouched,
    ] {
        let append_res = direct_ledger.append_event(
            NewAttemptHistoryEvent {
                timestamp_utc: utc(2025, 12, 24, 15, 1, 0)?,
                program_id: "DIRECT_P08".to_owned(),
                panel_id: "DIRECT_PANEL".to_owned(),
                data_domain: p08_domain.clone(),
                attempt_id: "att-direct-p08".to_owned(),
                event_kind: kind,
                returns_touched: kind == AttemptHistoryEventKind::ReturnsTouched,
                retired: false,
                prereg_sha256: Some(dummy_sha("direct_p08")),
                thresholds: None,
                thresholds_sha256: None,
                candidate_ids: Vec::new(),
                verdict: None,
                failed_economic_gates: Vec::new(),
                incident_id: None,
                incident_manifest_sha256: None,
                detail: "direct append bypass test".to_owned(),
            },
            inspector.self_identity(),
            &inspector,
        );
        assert!(matches!(
            append_res,
            Err(CustodianError::DomainRetiredResealForbidden { .. })
        ));
    }

    // Separator-folded custom domain overlap blocks `glbx-mdp3` / `glbx_mdp3` after `glbx.mdp3` touched returns!
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let cfg_orig = make_config(&temp, "SEP_PROG", "SEP_PANEL_1", "ledger_sep_1", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg_orig.clone(),
        &SealRequest {
            attempt_id: "att-sep-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_sep_1"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 15, 2, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 15, 3, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-fix1-sep-folding-123456".to_owned(),
            now_utc: utc(2025, 12, 24, 15, 4, 0)?,
        },
        &inspector,
    )?;
    let _tok = cust.mark_returns_touched("att-sep-1", utc(2025, 12, 24, 15, 5, 0)?, &inspector)?;

    let sep_evasion = PreregCustodian::seal_or_reseal(
        make_config(&temp, "NEW_PROG", "NEW_PANEL_2", "ledger_sep_2", &inspector),
        &SealRequest {
            attempt_id: "att-sep-evade".to_owned(),
            prereg_sha256: dummy_sha("prereg_sep_evade"),
            data_domain: DataDomainKey::new(
                "glbx-mdp3",
                "completely_different_class",
                "2018-01-01",
                "2021-12-31",
            )?,
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 15, 6, 0)?,
        },
        &mock_host,
        &inspector,
    );
    assert!(matches!(
        sep_evasion,
        Err(CustodianError::DomainRetiredResealForbidden { .. })
    ));

    // Forged custodian_state.json on disk with a P0-8 domain + recomputed record_sha256 MUST fail on open() & load_for_audit()!
    let state_path = cfg_orig.custodian_state_path();
    let mut forged_rec: CustodianRecord = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    forged_rec.data_domain =
        DataDomainKey::new("custom.feed", "us-equities", "2018-01-01", "2021-12-31")?;
    forged_rec.record_sha256 = forged_rec.compute_record_sha256()?;
    fs::write(&state_path, serde_json::to_string_pretty(&forged_rec)?)?;
    assert!(matches!(
        PreregCustodian::load_for_audit(cfg_orig.clone()),
        Err(CustodianError::DomainRetiredResealForbidden { .. })
    ));
    assert!(matches!(
        PreregCustodian::open(
            cfg_orig,
            utc(2025, 12, 24, 15, 7, 0)?,
            &mock_host,
            &inspector,
        ),
        Err(CustodianError::DomainRetiredResealForbidden { .. })
    ));
    Ok(())
}

#[test]
fn review_fix3_hidden_malformed_glued_compact_2026_dates_and_positive_offset_min_date() -> TestResult
{
    let temp = TempTestDir::new("fix3_date_variants")?;
    let inspector = LocalProcessInspector::new("test-fix3-dates");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("returns_data");
    fs::create_dir_all(&data_dir)?;

    let scope_2025 = utc(2025, 12, 31, 23, 59, 59)?;
    let cfg = make_config(&temp, "THERMO_V7", "FIX3_DATES", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-fix3-1".to_owned(),
            prereg_sha256: dummy_sha("prereg_fix3"),
            data_domain: k3_domain(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 24, 16, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 16, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-fix3-date-variants-12345".to_owned(),
            now_utc: utc(2025, 12, 24, 16, 2, 0)?,
        },
        &inspector,
    )?;
    let token =
        cust.mark_returns_touched("att-fix3-1", utc(2025, 12, 24, 16, 3, 0)?, &inspector)?;

    let mut auditor = ScopedPathAuditor::new(vec![data_dir.clone()])?;

    // Positive-offset RFC3339 timestamp derives min_date=2024-12-31, max_date=2025-01-01.
    let pos_file = data_dir.join("pos_offset.json");
    fs::write(
        &pos_file,
        br#"{"rows":[{"ts":"2025-01-01T00:00:00+05:00","ret":0.01}]}"#,
    )?;
    let opened = cust.open_forward_returns(&token, &mut auditor, &pos_file)?;
    assert_eq!(opened.min_date_observed.to_string(), "2024-12-31");
    assert_eq!(opened.max_date_observed.to_string(), "2025-01-01");
    assert_eq!(auditor.date_ceiling_breaches_observed(), 0);

    // Every sneaky hidden/malformed/glued/slash/compact 2026+ date MUST fail closed!
    let sneaky_payloads: &[(&str, &[u8])] = &[
        ("slash.csv", b"date,ret\n2025-12-31,0.01\n2026/01/02,0.02\n"),
        (
            "json_escaped_slash.json",
            br#"{"d":"2025-12-31","hidden":"2026\/01\/02"}"#,
        ),
        (
            "malformed_future.csv",
            b"date,ret\n2025-12-31,0.01\n2026-13-45,0.02\n",
        ),
        (
            "year_2100.csv",
            b"date,ret\n2025-12-31,0.01\n2100-01-01,0.02\n",
        ),
        ("glued_dates.csv", b"date,ret\n2025-12-312026-01-02,0.02\n"),
        (
            "compact_yyyymmdd.csv",
            b"date,compact\n2025-12-31,20260102\n",
        ),
    ];
    for (name, body) in sneaky_payloads {
        let p = data_dir.join(name);
        fs::write(&p, body)?;
        let res = cust.open_forward_returns(&token, &mut auditor, &p);
        assert!(
            matches!(res, Err(CustodianError::DateCeilingViolation { .. })),
            "expected DateCeilingViolation for {name}"
        );
    }
    assert_eq!(
        auditor.date_ceiling_breaches_observed(),
        sneaky_payloads.len()
    );
    Ok(())
}

#[test]
fn review_fix4_abort_forbids_overwriting_settled_and_replay_verifies_identity_kind_dir()
-> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("fix4_abort_binding")?;
    let inspector = LocalProcessInspector::new("test-fix4-abort");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    // Part A: Terminal Settled phase CANNOT be overwritten by abort_to_forensic_hold!
    let cfg_settled = make_config(
        &temp,
        "THERMO_V7",
        "FIX4_SETTLED",
        "ledger_settled",
        &inspector,
    );
    let mut cust_s = PreregCustodian::seal_or_reseal(
        cfg_settled,
        &SealRequest {
            attempt_id: "att-fix4-s".to_owned(),
            prereg_sha256: dummy_sha("prereg_fix4_s"),
            data_domain: isolated_domain("fix4_settled", "2021-12-31"),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 17, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_s.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 17, 1, 0)?,
        &inspector,
    )?;
    cust_s.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-fix4-settled-terminal-1234".to_owned(),
            now_utc: utc(2025, 12, 24, 17, 2, 0)?,
        },
        &inspector,
    )?;
    let tok_s =
        cust_s.mark_returns_touched("att-fix4-s", utc(2025, 12, 24, 17, 3, 0)?, &inspector)?;
    let auditor = read_clean_dated_auditor(&cust_s, &tok_s, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "fix4_settled.md")?;
    let proof_s = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "FIX4_SETTLED".to_owned(),
            attempt_id: "att-fix4-s".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2021,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 17, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    let _ = cust_s.settle_evaluation(
        tok_s,
        &proof_s,
        &clean_economics(),
        &EconomicThresholds::locked_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("fix4_settled.json"),
            summary: "Settled cleanly".to_owned(),
            now_utc: utc(2025, 12, 24, 17, 5, 0)?,
        },
        &inspector,
    )?;
    assert!(matches!(
        cust_s.abort_to_forensic_hold(
            "attempt overwrite settled".to_owned(),
            false,
            utc(2025, 12, 24, 17, 6, 0)?,
            &inspector,
        ),
        Err(CustodianError::StateTransitionDenied { .. })
    ));
    assert_eq!(cust_s.phase().variant_name(), "Settled");

    // Part B: Idempotent replay verifies incident_id, incident_kind, program/panel/attempt, AND incident_dir containment!
    let cfg_hold = make_config(&temp, "THERMO_V7", "FIX4_HOLD", "ledger_hold", &inspector);
    let mut cust_h = PreregCustodian::seal_or_reseal(
        cfg_hold.clone(),
        &SealRequest {
            attempt_id: "att-fix4-h".to_owned(),
            prereg_sha256: dummy_sha("prereg_fix4_h"),
            data_domain: isolated_domain("fix4_hold", "2021-12-31"),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 17, 10, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let archived = cust_h.abort_to_forensic_hold(
        "hold reason".to_owned(),
        false,
        utc(2025, 12, 24, 17, 11, 0)?,
        &inspector,
    )?;

    // Swap manifest kind to PreCustodianAbort with recomputed manifest_sha256 AND state hash -> MUST fail!
    let mut swapped_kind = archived.manifest.clone();
    swapped_kind.incident_kind = IncidentKind::PreCustodianAbort;
    swapped_kind.manifest_sha256 = swapped_kind.compute_manifest_sha256()?;
    fs::write(
        &archived.manifest_path,
        serde_json::to_string_pretty(&swapped_kind)?,
    )?;
    let state_path = cfg_hold.custodian_state_path();
    let mut rec: CustodianRecord = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    if let CustodianPhase::AbortedForensicHold {
        incident_manifest_sha256,
        ..
    } = &mut rec.phase
    {
        *incident_manifest_sha256 = swapped_kind.manifest_sha256.clone();
    }
    rec.record_sha256 = rec.compute_record_sha256()?;
    fs::write(&state_path, serde_json::to_string_pretty(&rec)?)?;
    let mut reloaded_kind = PreregCustodian::load_for_audit(cfg_hold.clone())?;
    assert!(matches!(
        reloaded_kind.abort_to_forensic_hold(
            "replay swapped kind".to_owned(),
            false,
            utc(2025, 12, 24, 17, 12, 0)?,
            &inspector,
        ),
        Err(CustodianError::ContractValidation { field, .. })
            if field == "abort_to_forensic_hold.manifest_binding"
    ));

    // Move valid manifest outside incident_dir + update custodian_state.json -> MUST fail containment check!
    let outside_dir = temp.path().join("incidents_outside");
    fs::create_dir_all(&outside_dir)?;
    let outside_manifest = outside_dir.join("moved_manifest.json");
    fs::write(
        &outside_manifest,
        serde_json::to_string_pretty(&archived.manifest)?,
    )?;
    let mut rec2: CustodianRecord = serde_json::from_str(&fs::read_to_string(&state_path)?)?;
    if let CustodianPhase::AbortedForensicHold {
        incident_manifest_path,
        incident_manifest_sha256,
        ..
    } = &mut rec2.phase
    {
        *incident_manifest_path = outside_manifest.display().to_string();
        *incident_manifest_sha256 = archived.manifest.manifest_sha256.clone();
    }
    rec2.record_sha256 = rec2.compute_record_sha256()?;
    fs::write(&state_path, serde_json::to_string_pretty(&rec2)?)?;
    let mut reloaded_dir = PreregCustodian::load_for_audit(cfg_hold)?;
    assert!(matches!(
        reloaded_dir.abort_to_forensic_hold(
            "replay outside incident_dir".to_owned(),
            false,
            utc(2025, 12, 24, 17, 13, 0)?,
            &inspector,
        ),
        Err(CustodianError::ContractValidation { field, .. })
            if field == "abort_to_forensic_hold.incident_manifest_path"
    ));
    Ok(())
}

#[test]
fn review_fix5_strict_threshold_sanity_bounds_and_at_least_as_strict_check() -> TestResult {
    let locked = EconomicThresholds::locked_v7_k2();
    assert_eq!(locked, EconomicThresholds::default_v7_k2());
    locked.validate()?;
    locked.validate_at_least_as_strict_as(&locked)?;

    // Zero or negative non-fractional floors/caps rejected (except min_spanning_t_stat == 0.0 allowed).
    let mut t_zero_turn = locked.clone();
    t_zero_turn.max_annualized_turnover = 0.0;
    assert!(matches!(
        t_zero_turn.validate(),
        Err(CustodianError::ContractValidation { .. })
    ));
    let mut t_zero_fric = locked.clone();
    t_zero_fric.max_annualized_friction_bps = 0.0;
    assert!(matches!(
        t_zero_fric.validate(),
        Err(CustodianError::ContractValidation { .. })
    ));
    let mut t_zero_sharpe = locked.clone();
    t_zero_sharpe.min_net_sharpe = 0.0;
    assert!(matches!(
        t_zero_sharpe.validate(),
        Err(CustodianError::ContractValidation { .. })
    ));
    let mut t_zero_net_t = locked.clone();
    t_zero_net_t.min_net_t_stat = 0.0;
    assert!(matches!(
        t_zero_net_t.validate(),
        Err(CustodianError::ContractValidation { .. })
    ));
    let mut t_zero_span = locked.clone();
    t_zero_span.min_spanning_t_stat = Some(0.0);
    t_zero_span.validate()?;
    let mut t_none_span = locked.clone();
    t_none_span.min_spanning_t_stat = None;
    t_none_span.validate()?;
    let mut t_neg_span = locked.clone();
    t_neg_span.min_spanning_t_stat = Some(-0.01);
    assert!(matches!(
        t_neg_span.validate(),
        Err(CustodianError::ContractValidation { .. })
    ));

    // All 6 fractional bounds strictly in (0.0, 1.0): both 0.0 and 1.0 rejected!
    for bad_frac in [0.0_f64, 1.0_f64, 1.5_f64, -0.1_f64] {
        let mut f1 = locked.clone();
        f1.max_single_day_gap_loss_frac = bad_frac;
        assert!(matches!(
            f1.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
        let mut f2 = locked.clone();
        f2.max_seasonality_r2 = bad_frac;
        assert!(matches!(
            f2.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
        let mut f3 = locked.clone();
        f3.max_crash_loss_frac = bad_frac;
        assert!(matches!(
            f3.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
        let mut f4 = locked.clone();
        f4.max_monthly_period_loss_frac = bad_frac;
        assert!(matches!(
            f4.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
        let mut f5 = locked.clone();
        f5.max_intramonth_shadow_loss_frac = bad_frac;
        assert!(matches!(
            f5.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
        let mut f6 = locked.clone();
        f6.max_single_root_pnl_share = bad_frac;
        assert!(matches!(
            f6.validate(),
            Err(CustodianError::ContractValidation { .. })
        ));
    }

    // Stricter thresholds pass validate_at_least_as_strict_as; any loosened gate fails!
    let mut stricter = locked.clone();
    stricter.max_annualized_turnover = 12.0;
    stricter.min_net_sharpe = 0.90;
    stricter.max_crash_loss_frac = 0.08;
    stricter.validate_at_least_as_strict_as(&locked)?;

    let mut looser_cap = locked.clone();
    looser_cap.max_annualized_turnover = 14.1;
    assert!(matches!(
        looser_cap.validate_at_least_as_strict_as(&locked),
        Err(CustodianError::ContractValidation { field, .. })
            if field == "max_annualized_turnover"
    ));

    let mut looser_floor = locked.clone();
    looser_floor.min_net_t_stat = 2.4;
    assert!(matches!(
        looser_floor.validate_at_least_as_strict_as(&locked),
        Err(CustodianError::ContractValidation { field, .. }) if field == "min_net_t_stat"
    ));
    Ok(())
}

#[test]
fn review_fix6_k2_seal_rejects_k3_scoped_proof_at_settlement() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("fix6_k2_vs_k3_proof")?;
    let inspector = LocalProcessInspector::new("test-fix6-scope");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;

    let scope_k2 = utc(2021, 12, 31, 23, 59, 59)?;
    let scope_k3 = utc(2025, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_V7", "FIX6_K2", "ledger", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-fix6-k2".to_owned(),
            prereg_sha256: dummy_sha("prereg_fix6_k2"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_k2,
            now_utc: utc(2025, 12, 24, 18, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 18, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-fix6-k2-vs-k3-scope-1234".to_owned(),
            now_utc: utc(2025, 12, 24, 18, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-fix6-k2", utc(2025, 12, 24, 18, 3, 0)?, &inspector)?;

    let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "fix6_k3_proof.md")?;
    // Proof measured cleanly on K3 dates (2024-05-08 <= 2025-12-31), passes check_all_clean(),
    // MUST STILL BE REJECTED when settling a K2 (2021-12-31) seal!
    let k3_proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V7".to_owned(),
            panel_id: "FIX6_K2".to_owned(),
            attempt_id: "att-fix6-k2".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: Some(1e-11),
            max_date_observed_utc: utc(2024, 5, 8, 12, 0, 0)?,
            scope_max_date_utc: scope_k3,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 24, 18, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(k3_proof.check_all_clean().is_ok());

    let res = cust.settle_evaluation(
        tok,
        &k3_proof,
        &clean_economics(),
        &EconomicThresholds::locked_v7_k2(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("fix6_bad_scope.json"),
            summary: "K3 proof smuggled into K2 seal".to_owned(),
            now_utc: utc(2025, 12, 24, 18, 5, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        res,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. })
            if invariant == "PROOF_SCOPE_CEILING_MATCH"
    ));
    assert!(matches!(
        cust.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn review_fix8_corrupt_lease_sidecar_fails_closed_and_reconcile_interrupted_armed() -> TestResult {
    let _guard = match LIVE_OS_CHILD_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let temp = TempTestDir::new("fix8_corrupt_lease_and_reconcile")?;
    let inspector = LocalProcessInspector::new("test-fix8-lease");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);

    // 1. Corrupt .lease.json MUST fail closed with LockOwnershipConflict (never reset fence_epoch=1!).
    let target = temp.path().join("guarded_state.json");
    let lease_path = temp.path().join("guarded_state.json.lease.json");
    fs::write(&lease_path, b"{not valid json")?;
    let corrupt_err = CustodianLockGuard::acquire(
        &target,
        inspector.self_identity(),
        utc(2025, 12, 24, 19, 0, 0)?,
        &inspector,
        Duration::from_secs(2),
        60,
    );
    assert!(matches!(
        corrupt_err,
        Err(CustodianError::LockOwnershipConflict { .. })
    ));

    // Corrupt lease_expires_utc inside otherwise valid JSON MUST ALSO fail closed!
    let bad_ts_lease = serde_json::json!({
        "owner": inspector.self_identity(),
        "acquired_utc": "2025-12-24T19:00:00Z",
        "lease_expires_utc": "NOT_A_TIMESTAMP",
        "fence_epoch": 9
    });
    fs::write(&lease_path, serde_json::to_string(&bad_ts_lease)?)?;
    let bad_ts_err = CustodianLockGuard::acquire(
        &target,
        inspector.self_identity(),
        utc(2025, 12, 24, 19, 1, 0)?,
        &inspector,
        Duration::from_secs(2),
        60,
    );
    assert!(matches!(
        bad_ts_err,
        Err(CustodianError::LockOwnershipConflict { .. })
    ));

    // 2. reconcile_interrupted_run from SingleEvalArmed enters AbortedForensicHold with zero refund.
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let cfg = make_config(&temp, "THERMO_V7", "FIX8_ARMED", "ledger_armed", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-fix8-armed".to_owned(),
            prereg_sha256: dummy_sha("prereg_fix8_armed"),
            data_domain: k2_domain(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 24, 19, 10, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 24, 19, 11, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-fix8-reconcile-armed-1234".to_owned(),
            now_utc: utc(2025, 12, 24, 19, 12, 0)?,
        },
        &inspector,
    )?;
    drop(cust);

    let mut reopened =
        PreregCustodian::open(cfg, utc(2025, 12, 24, 19, 13, 0)?, &mock_host, &inspector)?;
    let manifest = reopened.reconcile_interrupted_run(utc(2025, 12, 24, 19, 14, 0)?, &inspector)?;
    manifest.verify_integrity()?;
    assert_eq!(manifest.incident_kind, IncidentKind::AbortedForensicHold);
    assert!(matches!(
        reopened.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

// ============================================================================
// CP12 Commit 2 — P1-A Adversarial Regression Tests (Mark-Time Locked Guard)
// ============================================================================

#[test]
fn p1_a_two_live_handles_while_armed_and_snapshot_restore_block_second_token() -> TestResult {
    let temp = TempTestDir::new("p1_a_two_handles")?;
    let inspector = LocalProcessInspector::new("test-p1a-two-handles");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(
        &temp,
        "THERMO_CORE",
        "P1A_TWO_HANDLES",
        "ledger_h",
        &inspector,
    );
    let mut handle1 = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-p1a-h1".to_owned(),
            prereg_sha256: dummy_sha("p1a_two_handles"),
            data_domain: isolated_domain("p1a_two_handles", "2021-12-31"),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 1, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = handle1.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 1, 1, 0)?,
        &inspector,
    )?;
    handle1.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-two-handles-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 1, 2, 0)?,
        },
        &inspector,
    )?;

    // Snapshot custodian_state.json while Armed AND open a second live handle concurrently.
    let armed_state_snapshot = fs::read(cfg.custodian_state_path())?;
    let mut handle2 = PreregCustodian::open(
        cfg.clone(),
        utc(2025, 12, 26, 1, 2, 30)?,
        &mock_host,
        &inspector,
    )?;

    // First handle marks returns touched and gets the one-shot token.
    let _tok1 =
        handle1.mark_returns_touched("att-p1a-h1", utc(2025, 12, 26, 1, 3, 0)?, &inspector)?;

    // Second live handle (still holding Armed in memory) MUST fail closed under attempt_history lock!
    let second_mark =
        handle2.mark_returns_touched("att-p1a-h1", utc(2025, 12, 26, 1, 4, 0)?, &inspector);
    assert!(
        matches!(
            second_mark,
            Err(CustodianError::PostReturnResealForbidden { .. })
        ),
        "expected PostReturnResealForbidden on second live handle, got {second_mark:?}"
    );

    // Even restoring the earlier Armed custodian_state.json snapshot on disk MUST NOT allow re-minting!
    fs::write(cfg.custodian_state_path(), &armed_state_snapshot)?;
    let mut restored =
        PreregCustodian::open(cfg, utc(2025, 12, 26, 1, 5, 0)?, &mock_host, &inspector)?;
    let restored_mark =
        restored.mark_returns_touched("att-p1a-h1", utc(2025, 12, 26, 1, 6, 0)?, &inspector);
    assert!(
        matches!(
            restored_mark,
            Err(CustodianError::PostReturnResealForbidden { .. })
        ),
        "expected PostReturnResealForbidden after Armed state snapshot restore, got {restored_mark:?}"
    );
    Ok(())
}

#[test]
fn p1_a_two_armed_attempts_in_separate_ledger_dirs_block_second_mark() -> TestResult {
    let temp = TempTestDir::new("p1_a_two_armed")?;
    let inspector = LocalProcessInspector::new("test-p1a-two-armed");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg_a = make_config(&temp, "THERMO_CORE", "P1A_PANEL", "ledger_a", &inspector);
    let cfg_b = make_config(&temp, "THERMO_CORE", "P1A_PANEL", "ledger_b", &inspector);
    let dom = isolated_domain("p1a_two_armed", "2021-12-31");

    let mut cust_a = PreregCustodian::seal_or_reseal(
        cfg_a,
        &SealRequest {
            attempt_id: "att-p1a-a".to_owned(),
            prereg_sha256: dummy_sha("p1a_a"),
            data_domain: dom.clone(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 2, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_a.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 2, 1, 0)?,
        &inspector,
    )?;
    cust_a.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-armed-a-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 2, 2, 0)?,
        },
        &inspector,
    )?;

    // Arm a second attempt for the same panel in a different ledger_dir BEFORE either touches returns.
    let mut cust_b = PreregCustodian::seal_or_reseal(
        cfg_b,
        &SealRequest {
            attempt_id: "att-p1a-b".to_owned(),
            prereg_sha256: dummy_sha("p1a_b"),
            data_domain: dom,
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 2, 3, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_b.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 2, 4, 0)?,
        &inspector,
    )?;
    cust_b.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-armed-b-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 2, 5, 0)?,
        },
        &inspector,
    )?;

    // First armed attempt touches returns -> succeeds.
    let _tok_a =
        cust_a.mark_returns_touched("att-p1a-a", utc(2025, 12, 26, 2, 6, 0)?, &inspector)?;

    // Second armed attempt (different attempt_id, different ledger_dir) MUST fail closed at mark time!
    let err_b = cust_b.mark_returns_touched("att-p1a-b", utc(2025, 12, 26, 2, 7, 0)?, &inspector);
    assert!(
        matches!(err_b, Err(CustodianError::PostReturnResealForbidden { .. })),
        "expected PostReturnResealForbidden on second armed attempt, got {err_b:?}"
    );
    Ok(())
}

#[test]
fn p1_a_overlapping_domain_across_programs_armed_concurrently_blocks_second_mark() -> TestResult {
    let temp = TempTestDir::new("p1_a_overlap_prog")?;
    let inspector = LocalProcessInspector::new("test-p1a-overlap");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg_p1 = make_config(&temp, "PROG_ALPHA", "PANEL_1", "ledger_p1", &inspector);
    let cfg_p2 = make_config(&temp, "PROG_BETA", "PANEL_2", "ledger_p2", &inspector);
    let dom1 = DataDomainKey::new(
        "CME_GLBX_MDP3",
        "COMMODITY_FUTURES",
        "2010-06-01",
        "2021-12-31",
    )?;
    let dom2 = DataDomainKey::new(
        "cme-glbx-mdp3",
        "commodity_futures",
        "2018-01-01",
        "2025-12-31",
    )?;

    let mut cust1 = PreregCustodian::seal_or_reseal(
        cfg_p1,
        &SealRequest {
            attempt_id: "att-prog1".to_owned(),
            prereg_sha256: dummy_sha("p1a_prog1"),
            data_domain: dom1,
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 3, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust1.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 3, 1, 0)?,
        &inspector,
    )?;
    cust1.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-prog1-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 3, 2, 0)?,
        },
        &inspector,
    )?;

    let mut cust2 = PreregCustodian::seal_or_reseal(
        cfg_p2,
        &SealRequest {
            attempt_id: "att-prog2".to_owned(),
            prereg_sha256: dummy_sha("p1a_prog2"),
            data_domain: dom2,
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: utc(2025, 12, 31, 23, 59, 59)?,
            now_utc: utc(2025, 12, 26, 3, 3, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust2.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 3, 4, 0)?,
        &inspector,
    )?;
    cust2.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-prog2-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 3, 5, 0)?,
        },
        &inspector,
    )?;

    let _tok1 = cust1.mark_returns_touched("att-prog1", utc(2025, 12, 26, 3, 6, 0)?, &inspector)?;

    let err2 = cust2.mark_returns_touched("att-prog2", utc(2025, 12, 26, 3, 7, 0)?, &inspector);
    assert!(
        matches!(
            err2,
            Err(CustodianError::DomainRetiredResealForbidden { .. })
        ),
        "expected DomainRetiredResealForbidden for overlapping domain across programs, got {err2:?}"
    );
    Ok(())
}

#[test]
fn p1_a_low_memory_open_then_successful_reopen_does_not_lock_out() -> TestResult {
    let temp = TempTestDir::new("p1_a_low_mem_reopen")?;
    let inspector = LocalProcessInspector::new("test-p1a-lowmem");
    let healthy_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let oom_host = MockHostResourceProbe::clean(512 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_CORE", "P1A_LOWMEM", "ledger_lm", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-lowmem".to_owned(),
            prereg_sha256: dummy_sha("p1a_lowmem"),
            data_domain: isolated_domain("p1a_lowmem", "2021-12-31"),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 4, 0, 0)?,
        },
        &healthy_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 4, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-lowmem-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 4, 2, 0)?,
        },
        &inspector,
    )?;
    drop(cust);

    // Low-memory open appends PreCustodianAbort to attempt_history.jsonl WITHOUT updating custodian_state.json.
    let oom_err = PreregCustodian::open(
        cfg.clone(),
        utc(2025, 12, 26, 4, 3, 0)?,
        &oom_host,
        &inspector,
    );
    assert!(matches!(
        oom_err,
        Err(CustodianError::PreCustodianAbort { .. })
    ));

    // Once host memory recovers, reopening MUST succeed (no permanent lockout from tail-equality!).
    let mut reopened =
        PreregCustodian::open(cfg, utc(2025, 12, 26, 4, 4, 0)?, &healthy_host, &inspector)?;
    let tok =
        reopened.mark_returns_touched("att-lowmem", utc(2025, 12, 26, 4, 5, 0)?, &inspector)?;
    assert_eq!(tok.attempt_id(), "att-lowmem");
    Ok(())
}

#[test]
fn p1_a_crash_between_ledger_append_and_state_write_blocks_remint() -> TestResult {
    let temp = TempTestDir::new("p1_a_crash_window")?;
    let inspector = LocalProcessInspector::new("test-p1a-crash");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;

    let cfg = make_config(&temp, "THERMO_CORE", "P1A_CRASH", "ledger_cr", &inspector);
    let dom = isolated_domain("p1a_crash", "2021-12-31");
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg.clone(),
        &SealRequest {
            attempt_id: "att-crash".to_owned(),
            prereg_sha256: dummy_sha("p1a_crash"),
            data_domain: dom.clone(),
            thresholds: EconomicThresholds::locked_v7_k2(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 5, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 5, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1a-crash-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 5, 2, 0)?,
        },
        &inspector,
    )?;
    drop(cust);

    // Simulate process crash right after Step 1 (attempt_history ReturnsTouched fsynced)
    // and BEFORE Step 2 (custodian_state.json atomic rename still sits at SingleEvalArmed).
    let history = AttemptHistoryLedger::new(cfg.attempt_history_path())?;
    let _ = history.append_event(
        NewAttemptHistoryEvent {
            timestamp_utc: utc(2025, 12, 26, 5, 3, 0)?,
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "P1A_CRASH".to_owned(),
            data_domain: dom,
            attempt_id: "att-crash".to_owned(),
            event_kind: AttemptHistoryEventKind::ReturnsTouched,
            returns_touched: true,
            retired: false,
            prereg_sha256: Some(dummy_sha("p1a_crash")),
            thresholds: Some(EconomicThresholds::locked_v7_k2()),
            thresholds_sha256: None,
            candidate_ids: vec!["C1_PRIMARY".to_owned()],
            verdict: None,
            failed_economic_gates: Vec::new(),
            incident_id: None,
            incident_manifest_sha256: None,
            detail: "simulated crash before custodian_state.json rename".to_owned(),
        },
        inspector.self_identity(),
        &inspector,
    )?;

    // Reload sees SingleEvalArmed state, yet trying to re-mint ReturnsAccessToken MUST fail closed!
    let mut reopened =
        PreregCustodian::open(cfg, utc(2025, 12, 26, 5, 4, 0)?, &mock_host, &inspector)?;
    let remint =
        reopened.mark_returns_touched("att-crash", utc(2025, 12, 26, 5, 5, 0)?, &inspector);
    assert!(
        matches!(
            remint,
            Err(CustodianError::PostReturnResealForbidden { .. })
        ),
        "expected PostReturnResealForbidden after crash window, got {remint:?}"
    );
    Ok(())
}

// ============================================================================
// CP12 Commit 3 — P1-B Auditor Binding, Undated Read Taint, Optional ADMM & Beta
// ============================================================================

#[test]
fn p1_b_settlement_with_no_read_fails_closed_to_forensic_hold() -> TestResult {
    let temp = TempTestDir::new("p1_b_no_read")?;
    let inspector = LocalProcessInspector::new("test-p1b-noread");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;

    let cfg = make_config(&temp, "THERMO_CORE", "P1B_NOREAD", "ledger_nr", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-p1b-nr".to_owned(),
            prereg_sha256: dummy_sha("p1b_nr"),
            data_domain: isolated_domain("p1b_nr", "2021-12-31"),
            thresholds: EconomicThresholds::beta_trend_carry_charter(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 6, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 6, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1b-noread-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 6, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-p1b-nr", utc(2025, 12, 26, 6, 3, 0)?, &inspector)?;

    // Bound auditor that performed ZERO dated reads -> P1-B MUST fail closed unconditionally!
    let auditor = ScopedPathAuditor::new_for_token(vec![data_dir], &tok)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1b_noread.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "P1B_NOREAD".to_owned(),
            attempt_id: "att-p1b-nr".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: None,
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2021,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 26, 6, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(!proof.snapshot().date_ceiling_ok());
    let err = cust.settle_evaluation(
        tok,
        &proof,
        &clean_economics(),
        &EconomicThresholds::beta_trend_carry_charter(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("p1b_nr.json"),
            summary: "No-read settlement attempt".to_owned(),
            now_utc: utc(2025, 12, 26, 6, 5, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        err,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "DATE_CEILING_LE_2025_12_31"
    ));
    assert!(matches!(
        cust.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn p1_b_settlement_with_undated_read_bytes_decoy_fails_closed() -> TestResult {
    let temp = TempTestDir::new("p1_b_decoy_read")?;
    let inspector = LocalProcessInspector::new("test-p1b-decoy");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir)?;
    let dated_csv = data_dir.join("real_2021.csv");
    let decoy_bin = data_dir.join("decoy_unscanned.bin");
    fs::write(&dated_csv, b"date,ret\n2021-12-31,0.001\n")?;
    fs::write(
        &decoy_bin,
        b"opaque binary returns payload without date scan",
    )?;

    let cfg = make_config(&temp, "THERMO_CORE", "P1B_DECOY", "ledger_dc", &inspector);
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-p1b-dc".to_owned(),
            prereg_sha256: dummy_sha("p1b_dc"),
            data_domain: isolated_domain("p1b_dc", "2021-12-31"),
            thresholds: EconomicThresholds::beta_trend_carry_charter(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 7, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 7, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1b-decoy-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 7, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-p1b-dc", utc(2025, 12, 26, 7, 3, 0)?, &inspector)?;

    // Even if a clean dated read is performed first, ANY undated `read_bytes` decoy call
    // MUST monotonically taint the auditor and fail `date_ceiling_ok`!
    let mut auditor = ScopedPathAuditor::new_for_token(vec![data_dir], &tok)?;
    let _ = cust.open_forward_returns(&tok, &mut auditor, &dated_csv)?;
    let _ = auditor.read_bytes(&decoy_bin)?;
    assert_eq!(auditor.undated_reads_observed(), 1);

    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1b_decoy.md")?;
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "P1B_DECOY".to_owned(),
            attempt_id: "att-p1b-dc".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: None,
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2021,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 26, 7, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(!proof.snapshot().date_ceiling_ok());
    let err = cust.settle_evaluation(
        tok,
        &proof,
        &clean_economics(),
        &EconomicThresholds::beta_trend_carry_charter(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("p1b_dc.json"),
            summary: "Decoy read_bytes attempt".to_owned(),
            now_utc: utc(2025, 12, 26, 7, 5, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        err,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "DATE_CEILING_LE_2025_12_31"
    ));
    Ok(())
}

#[test]
fn p1_b_settlement_with_wrong_token_auditor_fails_closed() -> TestResult {
    let temp = TempTestDir::new("p1_b_wrong_auditor")?;
    let inspector = LocalProcessInspector::new("test-p1b-wrong-aud");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2021 = utc(2021, 12, 31, 23, 59, 59)?;
    let data_dir = temp.path().join("data");

    // Two disjoint panels A and B, each cleanly armed and touched.
    let cfg_a = make_config(&temp, "THERMO_CORE", "P1B_PANEL_A", "ledger_a", &inspector);
    let cfg_b = make_config(&temp, "THERMO_CORE", "P1B_PANEL_B", "ledger_b", &inspector);

    let mut cust_a = PreregCustodian::seal_or_reseal(
        cfg_a,
        &SealRequest {
            attempt_id: "att-aud-a".to_owned(),
            prereg_sha256: dummy_sha("p1b_aud_a"),
            data_domain: isolated_domain("p1b_aud_a", "2021-12-31"),
            thresholds: EconomicThresholds::beta_trend_carry_charter(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 8, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_a.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 8, 1, 0)?,
        &inspector,
    )?;
    cust_a.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1b-aud-a-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 8, 2, 0)?,
        },
        &inspector,
    )?;
    let tok_a =
        cust_a.mark_returns_touched("att-aud-a", utc(2025, 12, 26, 8, 3, 0)?, &inspector)?;
    let mut auditor_a = read_clean_dated_auditor(&cust_a, &tok_a, &data_dir)?;

    let mut cust_b = PreregCustodian::seal_or_reseal(
        cfg_b,
        &SealRequest {
            attempt_id: "att-aud-b".to_owned(),
            prereg_sha256: dummy_sha("p1b_aud_b"),
            data_domain: isolated_domain("p1b_aud_b", "2021-12-31"),
            thresholds: EconomicThresholds::beta_trend_carry_charter(),
            scope_max_date_utc: scope_2021,
            now_utc: utc(2025, 12, 26, 8, 4, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust_b.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 8, 5, 0)?,
        &inspector,
    )?;
    cust_b.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-p1b-aud-b-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 8, 6, 0)?,
        },
        &inspector,
    )?;
    let tok_b =
        cust_b.mark_returns_touched("att-aud-b", utc(2025, 12, 26, 8, 7, 0)?, &inspector)?;

    // Attempting to reuse auditor_a on cust_b::open_forward_returns MUST fail closed!
    let reuse_err = cust_b.open_forward_returns(
        &tok_b,
        &mut auditor_a,
        &data_dir.join("returns_dated_2021.csv"),
    );
    assert!(matches!(
        reuse_err,
        Err(CustodianError::ReturnsAccessTokenMismatch { .. })
    ));

    // And minting a proof for cust_b using auditor_a MUST fail at settlement with AUDITOR_TOKEN_BINDING_MISMATCH!
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "p1b_wrong_aud.md")?;
    let forged_proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "P1B_PANEL_B".to_owned(),
            attempt_id: "att-aud-b".to_owned(),
            trading_days_evaluated: 500,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: None,
            max_date_observed_utc: utc(2021, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2021,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 26, 8, 8, 0)?,
        },
        &auditor_a,
        &acc,
        &mock_host,
    )?;
    let settle_err = cust_b.settle_evaluation(
        tok_b,
        &forged_proof,
        &clean_economics(),
        &EconomicThresholds::beta_trend_carry_charter(),
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("p1b_wrong_aud.json"),
            summary: "Wrong auditor substitution".to_owned(),
            now_utc: utc(2025, 12, 26, 8, 9, 0)?,
        },
        &inspector,
    );
    assert!(matches!(
        settle_err,
        Err(CustodianError::RuntimeIntegrityBreach { invariant, .. }) if invariant == "AUDITOR_TOKEN_BINDING_MISMATCH"
    ));
    assert!(matches!(
        cust_b.phase(),
        CustodianPhase::AbortedForensicHold { .. }
    ));
    Ok(())
}

#[test]
fn p1_b_non_optimizer_optional_admm_none_and_beta_thresholds_settle_cleanly() -> TestResult {
    let temp = TempTestDir::new("p1_b_beta_opt_admm")?;
    let inspector = LocalProcessInspector::new("test-p1b-beta");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2025 = utc(2025, 12, 31, 23, 59, 59)?;
    let data_dir = temp.path().join("data_beta");

    let beta_thresholds = EconomicThresholds::beta_trend_carry_charter();
    beta_thresholds.validate()?;
    assert!((beta_thresholds.max_annualized_friction_bps - 50.0).abs() < 1e-12);
    assert!((beta_thresholds.min_net_sharpe - 0.30).abs() < 1e-12);
    assert_eq!(beta_thresholds.min_spanning_t_stat, None);
    assert!((beta_thresholds.max_crash_loss_frac - 0.30).abs() < 1e-12);

    let cfg = make_config(
        &temp,
        "THERMO_CORE",
        "BETA_TREND_CARRY",
        "ledger_beta",
        &inspector,
    );
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-beta-1".to_owned(),
            prereg_sha256: dummy_sha("beta_charter"),
            data_domain: isolated_domain("beta_trend_carry", "2025-12-31"),
            thresholds: beta_thresholds.clone(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 26, 9, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 9, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-beta-charter-1234567890".to_owned(),
            now_utc: utc(2025, 12, 26, 9, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched("att-beta-1", utc(2025, 12, 26, 9, 3, 0)?, &inspector)?;
    let auditor = read_clean_dated_auditor(&cust, &tok, &data_dir)?;
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "beta_report.md")?;

    // Half-specified optional ADMM (Some without tol) MUST fail check_all_clean!
    let bad_half_admm = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "BETA_TREND_CARRY".to_owned(),
            attempt_id: "att-beta-1".to_owned(),
            trading_days_evaluated: 3800,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: Some(0.0),
            admm_tolerance: None,
            max_date_observed_utc: utc(2025, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2025,
            report_artifact_path: report_path.clone(),
            measured_utc: utc(2025, 12, 26, 9, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(matches!(
        bad_half_admm.check_all_clean(),
        Err(("ADMM_RESIDUAL", _))
    ));

    // Non-optimizer strategy (admm = None/None) with realistic Beta SR=0.42, friction=38 bps,
    // spanning_t=0.0, crash_loss=0.22 MUST settle cleanly with Pass!
    let proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_CORE".to_owned(),
            panel_id: "BETA_TREND_CARRY".to_owned(),
            attempt_id: "att-beta-1".to_owned(),
            trading_days_evaluated: 3800,
            max_daily_nav_conservation_error: 1e-13,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: None,
            max_date_observed_utc: utc(2025, 12, 31, 12, 0, 0)?,
            scope_max_date_utc: scope_2025,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 26, 9, 5, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(proof.check_all_clean().is_ok());
    assert_eq!(proof.snapshot().admm_max_residual(), None);
    assert_eq!(proof.snapshot().admm_tolerance(), None);

    let beta_econ = EconomicKillSwitches {
        annualized_turnover: 6.2,
        annualized_friction_bps: 38.0,
        max_single_day_gap_loss_frac: 0.032,
        seasonality_r2: 0.04,
        net_sharpe: 0.42,
        net_t_stat: 1.65,
        spanning_t_stat: 0.0,
        crash_loss_frac: 0.22,
        worst_monthly_period_loss_frac: 0.085,
        intramonth_shadow_loss_frac: 0.11,
        max_single_root_pnl_share: 0.19,
        additional_economic_failures: Vec::new(),
    };
    let receipt = cust.settle_evaluation(
        tok,
        &proof,
        &beta_econ,
        &beta_thresholds,
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("beta_pass.json"),
            summary: "Plain Trend+Carry Beta implementation check pass".to_owned(),
            now_utc: utc(2025, 12, 26, 9, 6, 0)?,
        },
        &inspector,
    )?;
    receipt.verify_integrity()?;
    assert_eq!(receipt.verdict, EconomicVerdict::Pass);
    assert_eq!(
        receipt.runtime_integrity.auditor_history_entry_sha256(),
        proof.bound_history_entry_sha256()
    );
    Ok(())
}

#[test]
fn v9_hardening_all_five_audit_defects_closed_with_regressions() -> TestResult {
    use thermo_custodian::DateScanPolicy;

    let temp = TempTestDir::new("v9_five_defects")?;
    let inspector = LocalProcessInspector::new("test-v9-hardening");
    let mock_host = MockHostResourceProbe::clean(8 * 1024 * 1024 * 1024);
    let scope_2025 = utc(2025, 12, 31, 23, 59, 59)?;
    let data_dir = temp.path().join("data_v9");
    fs::create_dir_all(&data_dir)?;

    // Defect #5: beta_trend_carry_charter() sets min_spanning_t_stat = None so negative empirical
    // spanning_t_stat (-0.35) settles as Pass instead of false kill; locked_v7_k2() rejects None.
    let beta_thr = EconomicThresholds::beta_trend_carry_charter();
    assert_eq!(beta_thr.min_spanning_t_stat, None);
    let mut neg_span_econ = EconomicKillSwitches {
        annualized_turnover: 5.5,
        annualized_friction_bps: 32.0,
        max_single_day_gap_loss_frac: 0.025,
        seasonality_r2: 0.05,
        net_sharpe: 0.45,
        net_t_stat: 1.80,
        spanning_t_stat: -0.35,
        crash_loss_frac: 0.18,
        worst_monthly_period_loss_frac: 0.07,
        intramonth_shadow_loss_frac: 0.10,
        max_single_root_pnl_share: 0.20,
        additional_economic_failures: Vec::new(),
    };
    let beta_eval = neg_span_econ.evaluate(&beta_thr)?;
    assert_eq!(beta_eval.verdict, EconomicVerdict::Pass);
    assert!(
        beta_thr
            .validate_at_least_as_strict_as(&EconomicThresholds::locked_v7_k2())
            .is_err()
    );

    // Arm a custodian with declared domain 2022-01-01..2024-12-31 (strictly inside scope_2025).
    let cfg = make_config(
        &temp,
        "THERMO_V9",
        "HARDENING_5DEFECTS",
        "ledger_v9",
        &inspector,
    );
    let mut cust = PreregCustodian::seal_or_reseal(
        cfg,
        &SealRequest {
            attempt_id: "att-v9-hardening-1".to_owned(),
            prereg_sha256: dummy_sha("v9_hardening"),
            data_domain: DataDomainKey::new(
                "binance-free",
                "crypto-carry",
                "2022-01-01",
                "2024-12-31",
            )?,
            thresholds: beta_thr.clone(),
            scope_max_date_utc: scope_2025,
            now_utc: utc(2025, 12, 26, 10, 0, 0)?,
        },
        &mock_host,
        &inspector,
    )?;
    let _ = cust.register_all_candidates_pre_return(
        &clean_candidates()[..1],
        utc(2025, 12, 26, 10, 1, 0)?,
        &inspector,
    )?;
    cust.arm_single_evaluation(
        &ArmRequest {
            one_shot_nonce: "nonce-v9-hardening-5-defects".to_owned(),
            now_utc: utc(2025, 12, 26, 10, 2, 0)?,
        },
        &inspector,
    )?;
    let tok = cust.mark_returns_touched(
        "att-v9-hardening-1",
        utc(2025, 12, 26, 10, 3, 0)?,
        &inspector,
    )?;

    // Defect #1: Non-UTF-8 binary payload (.dbn / .f32 style) opens cleanly with verified timestamps,
    // and fails closed if any extracted timestamp reaches 2026+ or escapes declared domain!
    let bin_ok_path = data_dir.join("panel_2022_2024.dbn");
    let raw_non_utf8: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x80, 0xDE, 0xAD, 0xBE, 0xEF];
    fs::write(&bin_ok_path, &raw_non_utf8)?;
    let mut auditor = ScopedPathAuditor::new_for_token(vec![data_dir.clone()], &tok)?;
    let ts_2022 = utc(2022, 6, 15, 0, 0, 0)?;
    let ts_2024 = utc(2024, 12, 31, 23, 0, 0)?;
    let opened_bin = cust.open_forward_returns_binary(&tok, &mut auditor, &bin_ok_path, |_| {
        Ok(vec![ts_2022, ts_2024])
    })?;
    assert_eq!(opened_bin.bytes, raw_non_utf8);
    assert_eq!(opened_bin.date_token_count, 2);

    // Defect #2: Futures CSV with 2026 contract maturity column passes CsvObservationColumn policy
    // while observation dates remain strictly <= 2024-12-31, and hidden 2026 leaks still fail closed!
    let fut_csv = data_dir.join("futures_carry_2024.csv");
    fs::write(
        &fut_csv,
        "obs_date,symbol,contract_expiry,ret\n2024-12-30,ES,2026-06-19,0.0012\n2024-12-31,CL,2026-03-20,-0.0005\n",
    )?;
    let policy = DateScanPolicy::CsvObservationColumn {
        date_column: 0,
        allowed_maturity_columns: vec![2],
    };
    let opened_csv =
        cust.open_forward_returns_with_policy(&tok, &mut auditor, &fut_csv, &policy)?;
    assert_eq!(opened_csv.date_token_count, 2);

    // Symmetric optional ADMM (None, Some) MUST fail check_all_clean (X-14 P3-2)!
    let acc = CheckedFixedPointAccumulator::new(0);
    let report_path = write_clean_report(&temp, "v9_hardening_report.md")?;
    let bad_sym_admm = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V9".to_owned(),
            panel_id: "HARDENING_5DEFECTS".to_owned(),
            attempt_id: "att-v9-hardening-1".to_owned(),
            trading_days_evaluated: 1096,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: Some(1e-6),
            max_date_observed_utc: ts_2024,
            scope_max_date_utc: scope_2025,
            report_artifact_path: report_path.clone(),
            measured_utc: utc(2025, 12, 26, 10, 4, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(matches!(
        bad_sym_admm.check_all_clean(),
        Err(("ADMM_RESIDUAL", _))
    ));

    // Defect #3 (declared 2022-01-01..2024-12-31 vs actual 2025-01-10 file date) MUST fail closed
    // on a separate auditor without tainting the clean one!
    let escape_csv = data_dir.join("escape_2025.csv");
    fs::write(
        &escape_csv,
        "date,ret\n2024-12-31,0.001\n2025-01-10,0.002\n",
    )?;
    let mut taint_auditor = ScopedPathAuditor::new_for_token(vec![data_dir.clone()], &tok)?;
    assert!(matches!(
        cust.open_forward_returns(&tok, &mut taint_auditor, &escape_csv),
        Err(CustodianError::DateCeilingViolation { .. })
    ));
    assert_eq!(taint_auditor.date_ceiling_breaches_observed(), 1);

    // Hidden 2026 leak in a non-maturity column MUST still fail closed under CsvObservationColumn!
    let hidden_leak = data_dir.join("hidden_leak.csv");
    fs::write(
        &hidden_leak,
        "obs_date,note,contract_expiry,ret\n2024-12-31,peek_2026-01-05,2026-06-19,0.01\n",
    )?;
    assert!(matches!(
        cust.open_forward_returns_with_policy(&tok, &mut taint_auditor, &hidden_leak, &policy),
        Err(CustodianError::DateCeilingViolation { .. })
    ));

    // Clean auditor settles cleanly with negative spanning_t_stat under beta_trend_carry_charter!
    let clean_proof = RuntimeProbeHarness::measure_and_seal(
        &ProbeMeasurementInput {
            program_id: "THERMO_V9".to_owned(),
            panel_id: "HARDENING_5DEFECTS".to_owned(),
            attempt_id: "att-v9-hardening-1".to_owned(),
            trading_days_evaluated: 1096,
            max_daily_nav_conservation_error: 0.0,
            nav_tolerance: 1e-10,
            admm_max_residual: None,
            admm_tolerance: None,
            max_date_observed_utc: ts_2024,
            scope_max_date_utc: scope_2025,
            report_artifact_path: report_path,
            measured_utc: utc(2025, 12, 26, 10, 5, 0)?,
        },
        &auditor,
        &acc,
        &mock_host,
    )?;
    assert!(clean_proof.check_all_clean().is_ok());
    neg_span_econ.net_sharpe = 0.50;
    let receipt = cust.settle_evaluation(
        tok,
        &clean_proof,
        &neg_span_econ,
        &beta_thr,
        &SettleRequest {
            receipt_out_path: temp.path().join("receipts").join("v9_hardening_pass.json"),
            summary: "V9 5-defect custodian hardening clean pass".to_owned(),
            now_utc: utc(2025, 12, 26, 10, 6, 0)?,
        },
        &inspector,
    )?;
    receipt.verify_integrity()?;
    assert_eq!(receipt.verdict, EconomicVerdict::Pass);
    Ok(())
}
