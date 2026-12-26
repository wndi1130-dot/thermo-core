#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;
use thermo_referee::{
    EProcessSpec, PlanGraph, RefereeVerdict, Severity, benchmark_incremental_vs_rescan,
    build_demo_fixtures, evaluate_ramdas_eprocess, evaluate_rlvr_gate, render_human, render_sarif,
    scan_path_with_options, verify_plan_graph,
};

fn print_usage() {
    eprintln!(
        "thermo-referee — Deterministic Point-in-Time (PiT) Leakage Linter, DAG Verifier & E-Process CLI\n\
         Usage:\n\
           thermo-referee scan <file_or_dir> [--format human|json|sarif] [--fail-on critical|high|medium] [--include-tests]\n\
           thermo-referee demo\n\
           thermo-referee check <plan.json | -> [--json]\n\
           thermo-referee gate <returns.csv | -> [--downside-bound 0.02] [--family-size 1] [--hurdle-annual 0.0] [--days-per-year 365.25]\n\
           thermo-referee bench [--days 500] [--features 20] [--runs 11]"
    );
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
    let mut hurdle_ann = 0.0_f64;
    let mut days_per_year = 365.25_f64;
    let mut i = 1usize;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--downside-bound" => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    b = v;
                }
            }
            "--family-size" => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    m = v;
                }
            }
            "--hurdle-annual" => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    hurdle_ann = v;
                }
            }
            "--days-per-year" => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    days_per_year = v.max(1.0);
                }
            }
            _ => {}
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
    let mut ds = Vec::new();
    let step_hurdle = (1.0 + hurdle_ann).max(1e-6).ln() / days_per_year;
    for (li, line) in raw.lines().enumerate() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        let cols: Vec<&str> = tr.split(',').collect();
        let Ok(r_p) = cols[0].trim().parse::<f64>() else {
            if li == 0 {
                continue;
            }
            continue;
        };
        let d = if cols.len() >= 2
            && let Ok(r_b) = cols[1].trim().parse::<f64>()
        {
            r_p - r_b - hurdle_ann / days_per_year
        } else if hurdle_ann > 0.0 {
            (1.0 + r_p).max(1e-9).ln() - step_hurdle
        } else {
            r_p
        };
        ds.push(d);
    }
    let spec = EProcessSpec {
        downside_bound_b: b,
        family_size_m: m,
        alpha: 0.05,
        days_per_year,
    };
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
    let Some(target) = args.first() else {
        print_usage();
        return ExitCode::from(1);
    };
    let mut format = "human";
    let mut fail_on = Severity::High;
    let mut include_tests = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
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
            other => {
                eprintln!("unknown or incomplete scan option '{other}'");
                return ExitCode::from(1);
            }
        }
    }

    let report = match scan_path_with_options(Path::new(target), include_tests) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scan error: {e}");
            return ExitCode::from(1);
        }
    };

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
        "scan" => cmd_scan(&args[2..]),
        "demo" => cmd_demo(),
        "check" => cmd_check(&args[2..]),
        "gate" => cmd_gate(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        _ => {
            print_usage();
            ExitCode::from(1)
        }
    }
}
