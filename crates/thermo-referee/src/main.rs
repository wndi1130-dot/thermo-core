#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;
use thermo_referee::{
    EProcessSpec, PlanGraph, RefereeVerdict, ScanReport, Severity, benchmark_incremental_vs_rescan,
    build_demo_fixtures, evaluate_combined_eprocess, evaluate_ebh_fdr,
    evaluate_ons_betting_eprocess, evaluate_ramdas_eprocess, evaluate_rlvr_gate, render_human,
    render_sarif, scan_path_with_options, verify_plan_graph,
};

fn usage_text() -> &'static str {
    "thermo-referee — Deterministic Point-in-Time (PiT) Leakage Linter, DAG Verifier & E-Process CLI\n\
     Usage:\n\
       thermo-referee scan [--format human|json|sarif] [--fail-on critical|high|medium] [--include-tests] <file_or_dir>...\n\
       thermo-referee demo\n\
       thermo-referee check <plan.json | -> [--json]\n\
       thermo-referee gate <returns.csv | -> [--method grid|ons|combined] [--ret-col NAME] [--bench-col NAME] [--downside-bound 0.02] [--family-size 1] [--alpha 0.05] [--hurdle-annual 0.0] [--days-per-year 365.25]\n\
       thermo-referee ebh <evalues.csv | -> [--alpha 0.05] [--family-size M]\n\
       thermo-referee bench [--days 500] [--features 20] [--runs 11]\n\
       thermo-referee --version | --help"
}

fn print_usage() {
    eprintln!("{}", usage_text());
}

fn cmd_demo() -> ExitCode {
    println!(
        "=== THERMO-REFEREE DEMO (5 ADVERSARIAL PiT FIXTURES + RAMDAS E-PROCESS RLVR GATE) ==="
    );
    for (title, plan) in build_demo_fixtures() {
        match verify_plan_graph(&plan) {
            Ok(verdict) => match &verdict {
                RefereeVerdict::Pass {
                    checked_decisions,
                    min_slack_ms,
                    certificate_sha256,
                } => {
                    println!(
                        "[PASS]    {title}\n          decisions={checked_decisions} min_slack={:.1}h cert={}..",
                        (*min_slack_ms as f64) / 3_600_000.0,
                        &certificate_sha256[..16]
                    );
                }
                RefereeVerdict::Leak {
                    offending_decision,
                    excess_ms,
                    witness_path,
                    ..
                } => {
                    let chain: Vec<&str> =
                        witness_path.iter().map(|h| h.node_id.as_str()).collect();
                    println!(
                        "[LEAK]    {title}\n          decision={offending_decision} excess=+{:.1}h witness={}",
                        (*excess_ms as f64) / 3_600_000.0,
                        chain.join(" <- ")
                    );
                }
                RefereeVerdict::Unknown {
                    offending_node,
                    reason,
                    ..
                } => {
                    println!("[UNKNOWN] {title}\n          node={offending_node} reason={reason}");
                }
            },
            Err(e) => {
                eprintln!("[ERROR]   {title}: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // Demonstrate RLVR E-Process gate on zero-drift null vs strong positive drift
    let null_d: Vec<f64> = (0..500)
        .map(|i| if i % 2 == 0 { 0.004 } else { -0.004 })
        .collect();
    let pos_d: Vec<f64> = (0..500)
        .map(|i| if i % 2 == 0 { 0.0032 } else { -0.0008 })
        .collect();
    let spec = EProcessSpec::default();
    let ep_null = evaluate_ramdas_eprocess(&null_d, &spec);
    let ep_pos = evaluate_ramdas_eprocess(&pos_d, &spec);
    let clean_pit = RefereeVerdict::Pass {
        checked_decisions: 1,
        min_slack_ms: 1000,
        certificate_sha256: "demo".to_owned(),
    };
    let g_null = evaluate_rlvr_gate(&clean_pit, &ep_null, true);
    let g_pos = evaluate_rlvr_gate(&clean_pit, &ep_pos, true);
    println!(
        "\n--- RLVR E-Process Gate (Ramdas 2023 Exact 4-Point Mixture, b=2.0%, M=1, a=0.05 => E>=20) ---"
    );
    println!(
        "  Null Zero-Drift : MaxE={:7.2} | JKP_EB={:+.2} | RLVR_Reward={} | {}",
        ep_null.max_e_value, ep_null.jkp_eb_sharpe_tau025, g_null.rlvr_reward, g_null.reason
    );
    println!(
        "  Clean Edge Test : MaxE={:7.2} | JKP_EB={:+.2} | RLVR_Reward={} | {}",
        ep_pos.max_e_value, ep_pos.jkp_eb_sharpe_tau025, g_pos.rlvr_reward, g_pos.reason
    );
    ExitCode::SUCCESS
}

fn cmd_check(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        print_usage();
        return ExitCode::from(1);
    };
    let as_json = args.iter().any(|a| a == "--json");
    let raw = if path == "-" {
        let mut buf = String::new();
        match io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(e) => {
                eprintln!("error reading stdin: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error reading '{path}': {e}");
                return ExitCode::from(1);
            }
        }
    };
    let plan: PlanGraph = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error parsing plan JSON '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    match verify_plan_graph(&plan) {
        Ok(v) => {
            if as_json {
                match serde_json::to_string_pretty(&v) {
                    Ok(js) => println!("{js}"),
                    Err(e) => {
                        eprintln!("json encode error: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("{v:?}");
            }
            match v {
                RefereeVerdict::Pass { .. } => ExitCode::SUCCESS,
                RefereeVerdict::Leak { .. } => ExitCode::from(2),
                RefereeVerdict::Unknown { .. } => ExitCode::from(3),
            }
        }
        Err(e) => {
            eprintln!("verification error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_gate(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        print_usage();
        return ExitCode::from(1);
    };
    let mut b = 0.02_f64;
    let mut m = 1usize;
    let mut alpha = 0.05_f64;
    let mut hurdle_ann = 0.0_f64;
    let mut days_per_year = 365.25_f64;
    let mut method = "combined";
    let mut ret_col_opt: Option<String> = None;
    let mut bench_col_opt: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if i + 1 >= args.len() {
            eprintln!("missing value for flag '{flag}'");
            return ExitCode::from(1);
        }
        let val = args[i + 1].as_str();
        match flag {
            "--method" => method = val,
            "--ret-col" => ret_col_opt = Some(val.to_owned()),
            "--bench-col" => bench_col_opt = Some(val.to_owned()),
            "--downside-bound" => match val.parse::<f64>() {
                Ok(v) if v.is_finite() && v > 0.0 => b = v,
                _ => {
                    eprintln!("invalid --downside-bound '{val}' (must be positive finite f64)");
                    return ExitCode::from(1);
                }
            },
            "--family-size" => match val.parse::<usize>() {
                Ok(v) if v >= 1 => m = v,
                _ => {
                    eprintln!("invalid --family-size '{val}' (must be integer >= 1)");
                    return ExitCode::from(1);
                }
            },
            "--alpha" => match val.parse::<f64>() {
                Ok(v) if v.is_finite() && v > 0.0 && v <= 0.5 => alpha = v,
                _ => {
                    eprintln!("invalid --alpha '{val}' (must be in (0, 0.5])");
                    return ExitCode::from(1);
                }
            },
            "--hurdle-annual" => match val.parse::<f64>() {
                Ok(v) if v.is_finite() => hurdle_ann = v,
                _ => {
                    eprintln!("invalid --hurdle-annual '{val}'");
                    return ExitCode::from(1);
                }
            },
            "--days-per-year" => match val.parse::<f64>() {
                Ok(v) if v.is_finite() && v >= 1.0 => days_per_year = v,
                _ => {
                    eprintln!("invalid --days-per-year '{val}' (must be >= 1.0)");
                    return ExitCode::from(1);
                }
            },
            other => {
                eprintln!("unknown gate flag '{other}'");
                return ExitCode::from(1);
            }
        }
        i += 2;
    }

    let raw = if path == "-" {
        let mut buf = String::new();
        match io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(e) => {
                eprintln!("error reading stdin: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error reading '{path}': {e}");
                return ExitCode::from(1);
            }
        }
    };

    let non_empty: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        eprintln!("error: input CSV is empty");
        return ExitCode::from(1);
    }

    let first_cols: Vec<&str> = non_empty[0].split(',').map(str::trim).collect();
    let first_is_header = first_cols.iter().any(|c| c.parse::<f64>().is_err());

    let (ret_idx, bench_idx, data_start) = if first_is_header {
        let lower_hdr: Vec<String> = first_cols.iter().map(|c| c.to_ascii_lowercase()).collect();
        let r_idx = if let Some(ref name) = ret_col_opt {
            let nl = name.to_ascii_lowercase();
            let Some(pos) = lower_hdr.iter().position(|h| h == &nl) else {
                eprintln!(
                    "error: --ret-col '{name}' not found in CSV header {:?}",
                    first_cols
                );
                return ExitCode::from(1);
            };
            pos
        } else if first_cols.len() == 1 {
            0
        } else {
            const RET_NAMES: [&str; 9] = [
                "ret",
                "return",
                "returns",
                "strat_ret",
                "strategy_ret",
                "pnl",
                "d",
                "excess_ret",
                "r_p",
            ];
            let Some(pos) = lower_hdr
                .iter()
                .position(|h| RET_NAMES.contains(&h.as_str()))
            else {
                eprintln!(
                    "error: multi-column CSV {:?} requires explicit --ret-col <name> (refusing to guess index vs return columns)",
                    first_cols
                );
                return ExitCode::from(1);
            };
            pos
        };
        let b_idx = if let Some(ref name) = bench_col_opt {
            let nl = name.to_ascii_lowercase();
            let Some(pos) = lower_hdr.iter().position(|h| h == &nl) else {
                eprintln!(
                    "error: --bench-col '{name}' not found in CSV header {:?}",
                    first_cols
                );
                return ExitCode::from(1);
            };
            Some(pos)
        } else {
            const BENCH_NAMES: [&str; 5] = ["bench", "benchmark", "rf", "tbill", "r_b"];
            lower_hdr
                .iter()
                .position(|h| BENCH_NAMES.contains(&h.as_str()))
                .filter(|&p| p != r_idx)
        };
        (r_idx, b_idx, 1usize)
    } else {
        if first_cols.len() > 1 {
            eprintln!(
                "error: headerless multi-column CSV ({} columns) rejected fail-closed (indexed CSVs like `0,0.01` or `20240102,0.01` cannot be parsed safely without named headers)",
                first_cols.len()
            );
            return ExitCode::from(1);
        }
        if ret_col_opt.is_some() || bench_col_opt.is_some() {
            eprintln!("error: --ret-col/--bench-col specified on headerless CSV");
            return ExitCode::from(1);
        }
        (0usize, None, 0usize)
    };

    let mut ds = Vec::new();
    let step_hurdle = (1.0 + hurdle_ann).max(1e-6).ln() / days_per_year;
    for (row_offset, line) in non_empty.iter().enumerate().skip(data_start) {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        let Some(r_raw) = cols.get(ret_idx) else {
            eprintln!(
                "error: CSV row {} has {} column(s), missing return column index {}",
                row_offset + 1,
                cols.len(),
                ret_idx
            );
            return ExitCode::from(1);
        };
        let Ok(r_p) = r_raw.parse::<f64>() else {
            eprintln!(
                "error: unparseable return '{}' at CSV row {} (fail-closed; refusing to drop rows)",
                r_raw,
                row_offset + 1
            );
            return ExitCode::from(1);
        };
        let d = if let Some(bi) = bench_idx {
            let Some(b_raw) = cols.get(bi) else {
                eprintln!(
                    "error: CSV row {} missing benchmark column index {}",
                    row_offset + 1,
                    bi
                );
                return ExitCode::from(1);
            };
            let Ok(r_b) = b_raw.parse::<f64>() else {
                eprintln!(
                    "error: unparseable benchmark '{}' at CSV row {}",
                    b_raw,
                    row_offset + 1
                );
                return ExitCode::from(1);
            };
            r_p - r_b - hurdle_ann / days_per_year
        } else if hurdle_ann > 0.0 {
            (1.0 + r_p).max(1e-9).ln() - step_hurdle
        } else {
            r_p
        };
        ds.push(d);
    }

    if ds.is_empty() {
        eprintln!("error: CSV contains zero data observations");
        return ExitCode::from(1);
    }

    let spec = EProcessSpec {
        downside_bound_b: b,
        family_size_m: m,
        alpha,
        days_per_year,
    };
    match method {
        "combined" => {
            let eval = evaluate_combined_eprocess(&ds, &spec);
            match serde_json::to_string_pretty(&eval) {
                Ok(js) => println!("{js}"),
                Err(e) => {
                    eprintln!("json error: {e}");
                    return ExitCode::from(1);
                }
            }
            if eval.evidence_pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        "ons" => {
            let eval = evaluate_ons_betting_eprocess(&ds, &spec);
            match serde_json::to_string_pretty(&eval) {
                Ok(js) => println!("{js}"),
                Err(e) => {
                    eprintln!("json error: {e}");
                    return ExitCode::from(1);
                }
            }
            if eval.evidence_pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        "grid" => {
            let eval = evaluate_ramdas_eprocess(&ds, &spec);
            match serde_json::to_string_pretty(&eval) {
                Ok(js) => println!("{js}"),
                Err(e) => {
                    eprintln!("json error: {e}");
                    return ExitCode::from(1);
                }
            }
            if eval.evidence_pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        other => {
            eprintln!("unsupported --method '{other}' (expected grid|ons|combined)");
            ExitCode::from(1)
        }
    }
}

fn cmd_ebh(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        print_usage();
        return ExitCode::from(1);
    };
    let mut alpha = 0.05_f64;
    let mut family_size_opt: Option<usize> = None;
    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        if i + 1 >= args.len() {
            eprintln!("missing value for flag '{flag}'");
            return ExitCode::from(1);
        }
        let val = args[i + 1].as_str();
        match flag {
            "--alpha" => match val.parse::<f64>() {
                Ok(v) if v.is_finite() && v > 0.0 && v <= 0.5 => alpha = v,
                _ => {
                    eprintln!("invalid --alpha '{val}'");
                    return ExitCode::from(1);
                }
            },
            "--family-size" => match val.parse::<usize>() {
                Ok(v) if v >= 1 => family_size_opt = Some(v),
                _ => {
                    eprintln!("invalid --family-size '{val}'");
                    return ExitCode::from(1);
                }
            },
            other => {
                eprintln!("unknown ebh flag '{other}'");
                return ExitCode::from(1);
            }
        }
        i += 2;
    }
    let raw = if path == "-" {
        let mut buf = String::new();
        match io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(e) => {
                eprintln!("error reading stdin: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error reading '{path}': {e}");
                return ExitCode::from(1);
            }
        }
    };
    let non_empty: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        eprintln!("error: e-value CSV is empty");
        return ExitCode::from(1);
    }
    let mut cands = Vec::new();
    for (li, line) in non_empty.iter().enumerate() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if li == 0 {
            let last_is_num = cols.last().is_some_and(|c| c.parse::<f64>().is_ok());
            if !last_is_num {
                continue; // skip header row
            }
        }
        let (id, e_raw) = if cols.len() == 2 {
            (cols[0].to_owned(), cols[1])
        } else if cols.len() == 1 {
            (format!("cand_{li}"), cols[0])
        } else {
            eprintln!(
                "error: row {} has {} columns (expected `id,e_value` or `e_value`)",
                li + 1,
                cols.len()
            );
            return ExitCode::from(1);
        };
        let Ok(e_val) = e_raw.parse::<f64>() else {
            eprintln!(
                "error: unparseable e-value '{}' at row {} (fail-closed; refusing to shrink M)",
                e_raw,
                li + 1
            );
            return ExitCode::from(1);
        };
        if !e_val.is_finite() || e_val < 0.0 {
            eprintln!(
                "error: invalid negative/non-finite e-value '{}' at row {}",
                e_raw,
                li + 1
            );
            return ExitCode::from(1);
        }
        cands.push((id, e_val));
    }
    let m = match family_size_opt {
        Some(explicit_m) if explicit_m < cands.len() => {
            eprintln!(
                "error: --family-size {} is smaller than parsed candidates {}",
                explicit_m,
                cands.len()
            );
            return ExitCode::from(1);
        }
        Some(explicit_m) => explicit_m,
        None => cands.len(),
    };
    let rep = evaluate_ebh_fdr(&cands, alpha, m);
    match serde_json::to_string_pretty(&rep) {
        Ok(js) => println!("{js}"),
        Err(e) => {
            eprintln!("json error: {e}");
            return ExitCode::from(1);
        }
    }
    if rep.discoveries > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_bench(args: &[String]) -> ExitCode {
    let mut days = 500usize;
    let mut features = 20usize;
    let mut runs = 11usize;
    let mut i = 0usize;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--days" => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    days = v;
                }
            }
            "--features" => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    features = v;
                }
            }
            "--runs" => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    runs = v;
                }
            }
            _ => {}
        }
        i += 2;
    }
    match benchmark_incremental_vs_rescan(days, features, runs) {
        Ok(rep) => {
            println!(
                "=== THERMO-REFEREE CPU BENCHMARK (Incremental DAG vs Optimized Rust Rescan S3) ==="
            );
            println!(
                "Nodes={} | Edges={} | Decisions={} | Runs={}",
                rep.total_nodes, rep.total_edges, rep.decisions, rep.runs
            );
            println!(
                "Incremental Referee Median : {:8.3} ms\nRescan Comparator S3 Median: {:8.3} ms\nSpeedup (S3 / Referee)     : {:8.2}x | Verdicts Match: {}",
                rep.referee_median_ms, rep.rescan_median_ms, rep.speedup_x, rep.verdicts_match
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("benchmark error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let mut format = "human";
    let mut fail_on = Severity::High;
    let mut include_tests = false;
    let mut targets: Vec<&str> = Vec::new();
    let mut after_double_dash = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            targets.push(arg);
            i += 1;
            continue;
        }
        match arg {
            "--" => {
                after_double_dash = true;
                i += 1;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].as_str();
                i += 2;
            }
            "--fail-on" if i + 1 < args.len() => {
                if let Some(sev) = Severity::parse(&args[i + 1]) {
                    fail_on = sev;
                } else {
                    eprintln!(
                        "invalid --fail-on value '{}' (expected critical|high|medium)",
                        args[i + 1]
                    );
                    return ExitCode::from(1);
                }
                i += 2;
            }
            "--include-tests" => {
                include_tests = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!("{}", usage_text());
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("unknown or incomplete scan option '{other}'");
                return ExitCode::from(1);
            }
            path_arg => {
                targets.push(path_arg);
                i += 1;
            }
        }
    }

    if targets.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }

    let mut report = ScanReport {
        files_scanned: 0,
        lines_scanned: 0,
        elapsed_ms: 0.0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        skipped_files: Vec::new(),
        findings: Vec::new(),
    };
    for target in &targets {
        match scan_path_with_options(Path::new(target), include_tests) {
            Ok(r) => {
                report.files_scanned += r.files_scanned;
                report.lines_scanned += r.lines_scanned;
                report.elapsed_ms += r.elapsed_ms;
                report.critical_count += r.critical_count;
                report.high_count += r.high_count;
                report.medium_count += r.medium_count;
                report.skipped_files.extend(r.skipped_files);
                report.findings.extend(r.findings);
            }
            Err(e) => {
                eprintln!("scan error ({target}): {e}");
                return ExitCode::from(1);
            }
        }
    }

    match format {
        "human" => print!("{}", render_human(&report)),
        "json" => match serde_json::to_string_pretty(&report) {
            Ok(js) => println!("{js}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return ExitCode::from(1);
            }
        },
        "sarif" => match serde_json::to_string_pretty(&render_sarif(&report)) {
            Ok(js) => println!("{js}"),
            Err(e) => {
                eprintln!("sarif json error: {e}");
                return ExitCode::from(1);
            }
        },
        other => {
            eprintln!("unsupported --format '{other}' (expected human|json|sarif)");
            return ExitCode::from(1);
        }
    }

    if report.has_at_or_above(fail_on) {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return ExitCode::from(1);
    };
    match cmd {
        "--version" | "-V" => {
            println!("thermo-referee {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => {
            println!("{}", usage_text());
            ExitCode::SUCCESS
        }
        "scan" => cmd_scan(&args[2..]),
        "demo" => cmd_demo(),
        "check" => cmd_check(&args[2..]),
        "gate" => cmd_gate(&args[2..]),
        "ebh" => cmd_ebh(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        _ => {
            print_usage();
            ExitCode::from(1)
        }
    }
}
