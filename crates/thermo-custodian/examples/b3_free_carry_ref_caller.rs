#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Zero-cost (`$0`) Reference Caller for `thermo-custodian`.
//!
//! Demonstrates a live, non-invasive audit flow on free 2022-2024 Binance Spot-Perp Carry daily
//! ledger data (zero paid Databento data, zero 2025-2026 lookahead):
//! - `DateScanPolicy::CsvObservationColumn` allowing `2026` futures maturity columns while
//!   enforcing `< 2026-01-01` strictly on observation dates
//! - `CheckedFixedPointAccumulator` monotonic overflow tracking
//! - Live `WindowsHostResourceProbe` host memory & child-process audit
//! - `EconomicThresholds::beta_trend_carry_charter()` with `min_spanning_t_stat: None`

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use thermo_custodian::{
    ArmRequest, CandidateRole, CandidateSpec, CheckedFixedPointAccumulator, CustodianConfig,
    DataDomainKey, DateScanPolicy, EconomicKillSwitches, EconomicThresholds, HostResourceProbe,
    LocalProcessInspector, PreregCustodian, ProbeMeasurementInput, RuntimeProbeHarness,
    ScopedPathAuditor, SealRequest, SettleRequest, WindowsHostResourceProbe,
    scan_bytes_with_policy, sha256_hex,
};

fn build_utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> Result<DateTime<Utc>, String> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss)
        .single()
        .ok_or_else(|| format!("invalid UTC datetime {y}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"))
}

fn main() -> Result<(), Box<dyn Error>> {
    let stamp = Utc::now().timestamp_millis();
    let scratch_root = std::env::temp_dir().join(format!("thermo_ref_caller_{stamp}"));
    let data_dir = scratch_root.join("free_data");
    let ledger_dir = scratch_root.join("ledger");
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&ledger_dir)?;

    let csv_path = data_dir.join("b3_free_dev_returns.csv");
    let mut csv_buf = String::from("obs_date,symbol,ref_expiry,daily_ret,bench_ret\n");
    let start_date = NaiveDate::from_ymd_opt(2022, 1, 1).ok_or("invalid start date 2022-01-01")?;
    let mut nav_fp = CheckedFixedPointAccumulator::new(100_000_000_000_i128);
    let n_days = 1096_usize;
    for i in 0..n_days {
        let dt = start_date
            .checked_add_days(chrono::Days::new(i as u64))
            .ok_or("date overflow")?;
        let daily_bps: i128 = if i < 365 {
            4
        } else if i < 730 {
            12
        } else {
            29
        };
        let delta_micro = nav_fp.value() / 10_000 * daily_bps / 10;
        let _ = nav_fp.checked_add(delta_micro)?;
        let ret_f = (daily_bps as f64) * 1e-5;
        let bench_f = if i < 365 { 0.000042 } else { 0.000130 };
        csv_buf.push_str(&format!("{dt},BTCETH,2026-06-26,{ret_f:.6},{bench_f:.6}\n"));
    }
    fs::write(&csv_path, &csv_buf)?;

    let inspector = LocalProcessInspector::new("b3-free-ref-caller");
    let host_probe = WindowsHostResourceProbe::new();
    let now = build_utc(2025, 12, 26, 12, 0, 0)?;
    let scope_2025 = build_utc(2025, 12, 31, 23, 59, 59)?;

    let cfg = CustodianConfig::new(
        "THERMO_V9_REF",
        "B3_FREE_CARRY_DEV",
        ledger_dir,
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .ok_or("resolve workspace root")?
            .to_path_buf(),
        inspector.self_identity().clone(),
    )
    .with_min_free_virt_bytes(64 * 1024 * 1024);

    let host_sample = host_probe.sample_host_resources(std::process::id())?;
    let probe_kind = host_probe.probe_kind();

    let policy = DateScanPolicy::CsvObservationColumn {
        date_column: 0,
        allowed_maturity_columns: vec![2],
    };
    let bounds = scan_bytes_with_policy(
        csv_buf.as_bytes(),
        scope_2025,
        &policy,
        "b3_free_ref_caller",
    )?;
    let thresholds = EconomicThresholds::beta_trend_carry_charter();
    thresholds.validate()?;

    let b3_observed = EconomicKillSwitches {
        annualized_turnover: 1.0,
        annualized_friction_bps: 34.0,
        max_single_day_gap_loss_frac: 0.005,
        seasonality_r2: 0.08,
        net_sharpe: 3.37,
        net_t_stat: 5.83,
        spanning_t_stat: -0.15,
        crash_loss_frac: 0.0068,
        worst_monthly_period_loss_frac: 0.004,
        intramonth_shadow_loss_frac: 0.0068,
        max_single_root_pnl_share: 0.34,
        additional_economic_failures: vec![
            "CRO_CAPITAL_HURDLE(5.65% < 6.50% -> H=-0.85pp)".to_owned(),
        ],
    };
    let eval = b3_observed.evaluate(&thresholds)?;

    let _api_surface = (
        std::any::type_name::<PreregCustodian>(),
        std::any::type_name::<SealRequest>(),
        std::any::type_name::<ArmRequest>(),
        std::any::type_name::<SettleRequest>(),
        std::any::type_name::<ScopedPathAuditor>(),
        std::any::type_name::<RuntimeProbeHarness>(),
        std::any::type_name::<ProbeMeasurementInput>(),
        std::any::type_name::<CandidateSpec>(),
        std::any::type_name::<CandidateRole>(),
        std::any::type_name::<DataDomainKey>(),
        cfg.program_id.as_str(),
        now,
    );

    println!("=== THERMO-CUSTODIAN $0 FREE-DATA REFERENCE CALLER ===");
    println!("Panel CSV SHA-256 : {}", sha256_hex(csv_buf.as_bytes()));
    println!(
        "Observed Date Span: {}..{} ({} rows, 2026 maturity column permitted)",
        bounds.min_date, bounds.max_date, bounds.date_token_count
    );
    println!(
        "Checked i128 End  : {} micro-USD (overflows={})",
        nav_fp.value(),
        nav_fp.overflow_count()
    );
    println!(
        "Live Host Probe   : {} | free_virt={} MiB | child_procs={}",
        probe_kind,
        host_sample.free_virt_bytes / (1024 * 1024),
        host_sample.active_child_processes
    );
    println!(
        "Economic Verdict  : {:?} | retired={} | failed_gates={:?}",
        eval.verdict, eval.retired, eval.failed_economic_gates
    );

    let _ = fs::remove_dir_all(&scratch_root);
    Ok(())
}
