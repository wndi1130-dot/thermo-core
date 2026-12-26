#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use thermo_referee::{
    RULES, Severity, render_human, render_sarif, scan_ipynb_source, scan_python_source,
};

#[test]
fn detects_all_twelve_canonical_leakage_rules() {
    let leaky_script = r#"
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, KFold

# TR001: future shift in signal
df["signal"] = df["close"].shift(-1) > df["close"]

# TR002: centered rolling window (multiline!)
df["ma_mid"] = (
    df["close"]
    .rolling(20, center=True)
    .mean()
)

# TR003: backward fill
df["price"] = df["price"].bfill()
df["alt"] = df["alt"].fillna(method="backfill")

# TR004: global full-sample scaler, qcut, z-score, and time-series rank
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X_all)
df["bucket"] = pd.qcut(df["vol"], 5)
df["z"] = (df["close"] - df["close"].mean()) / df["close"].std()
df["rk"] = df["close"].rank(pct=True)

# TR005: forward merge_asof
merged = pd.merge_asof(trades, quotes, on="ts", direction="forward")

# TR006: unlagged same-bar execution
df["strat_ret"] = df["signal"] * df["returns"]

# TR007: shuffled train_test_split & KFold
X_tr, X_te = train_test_split(X_scaled, test_size=0.2)
kf = KFold(n_splits=5)

# TR008: unlagged exact-date macro merge
df_macro = pd.merge(prices, fred_cpi, on="date")

# TR009: full-sample survivorship selection
top_assets = total_returns.nlargest(5)

# TR010: pretrained LLM without pretraining_cutoff guard
resp = call_llm(model="gpt-4o", prompt=headline)

# TR011: zero trading costs
bt = Backtest(df, MyStrat, commission=0.0)

# TR012: uncorrected grid search
for w in [5, 10, 20, 50]:
    sharpes.append(run_bt(w))
best = max(sharpes)
"#;

    let findings = scan_python_source("leaky_all.py", leaky_script, None);
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    for rule in RULES {
        assert!(
            ids.contains(&rule.id),
            "expected rule {} ({}) to trigger; got {:?}",
            rule.id,
            rule.slug,
            ids
        );
    }
}

#[test]
fn clean_point_in_time_script_has_zero_false_positives() {
    let clean_script = r#"
"""
Docstring mentioning df.shift(-1), rolling(center=True), bfill(),
StandardScaler().fit_transform(X), and commission=0 must NEVER trigger.
"""
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import TimeSeriesSplit, train_test_split

PRETRAINING_CUTOFF_UTC = "2024-01-01T00:00:00Z"

# Comments mentioning .bfill() or .shift(-1) or KFold() must NEVER trigger
df["target"] = df["close"].shift(-1) / df["close"] - 1.0
df["fwd_ret"] = df["close"].pct_change(-1)

# Causal trailing features & forward-fill only
df["price"] = df["price"].ffill()
df["ma20"] = df["close"].rolling(20).mean()
df["z_causal"] = (df["close"] - df["close"].expanding(60).mean()) / df["close"].expanding(60).std()
df["cs_rank"] = panel_df.rank(axis=1, pct=True)
df["cs_rank_col"] = panel_df.rank(axis="columns", pct=True)
df["grp_rank"] = panel_df.groupby("date")["ret"].rank(pct=True)

# Proper Point-in-Time backward asof join
df_pit = pd.merge_asof(prices, alfred_cpi, left_on="trade_ts", right_on="release_ts", direction="backward")

# Properly lagged signal execution & benign arithmetic
df["signal"] = (df["close"] > df["ma20"]).astype(float).shift(1)
df["strat_ret"] = df["signal"] * df["returns"]
net_ret = df["returns"] - df["fee"] * df["signal"]

# Chronological split + Pipeline + realistic costs + DSR/holdout check
X_train, X_test = train_test_split(X, test_size=0.3, shuffle=False)
pipe = Pipeline([("scaler", StandardScaler())])
X_train_scaled = pipe.fit_transform(X_train)
tscv = TimeSeriesSplit(n_splits=5)
bt = Backtest(df, MyStrat, commission=0.001)
sharpe = df["strat_ret"].mean() / df["strat_ret"].std() * (252 ** 0.5)
stats = {"mu": df["strat_ret"].mean(), "sd": df["strat_ret"].std()}
clamped = max(sharpe, 0.0)
logger.info("Using gpt-4o summary report")
out = F.interpolate(tensor, scale_factor=2)
deflated_sharpe = compute_dsr(sharpe, m=5)
"#;

    let findings = scan_python_source("clean_pit.py", clean_script, None);
    assert!(
        findings.is_empty(),
        "clean PiT script should yield 0 false positives, got: {findings:#?}"
    );
}

#[test]
fn auditor_regressions_noqa_kwargs_nested_shift_free_imports_hex_and_sarif_uris() {
    // 1. Unrelated `# noqa: E501` or typo `# thermo-referee: ignore TR01` MUST NOT suppress TR001
    let noqa_bypass = r#"
df["a"] = df["close"].shift(-1)  # noqa: E501
df["b"] = df["close"].shift(-1)  # thermo-referee: ignore TR01
"#;
    let f1 = scan_python_source("noqa_test.py", noqa_bypass, None);
    assert_eq!(
        f1.len(),
        2,
        "unrelated noqa/typo must not suppress TR001: {f1:?}"
    );

    // 2. Keyword negative shifts, parenthesized negative shift, non-target feature_target_enc
    let tr001_edges = r#"
df["a"] = df["close"].shift(periods=-1)
df["b"] = df["close"].shift((-2))
df["feature_target_enc"] = df["close"].shift(-1)
df["c"] = df["close"].shift(-0.0)
"#;
    let f2 = scan_python_source("tr001_edges.py", tr001_edges, None);
    assert_eq!(
        f2.len(),
        3,
        "expected 3 TR001 findings (excluding -0.0): {f2:?}"
    );

    // 3. Nested `.shift(1)` inside np.where must NOT mark `signal` as lagged; overwriting removes lag
    let tr006_edges = r#"
df["signal"] = np.where(df["close"] > df["close"].shift(1), 1.0, -1.0)
df["pnl"] = df["signal"] * df["returns"]
"#;
    let f3 = scan_python_source("tr006_edges.py", tr006_edges, None);
    assert!(
        f3.iter().any(|f| f.rule_id == "TR006"),
        "nested close.shift(1) must not suppress TR006: {f3:?}"
    );

    // 4. Free-imported merge_asof/qcut + module-prefixed sklearn.model_selection.train_test_split + Polars fill_null
    let unified_calls = r#"
from pandas import merge_asof, qcut
import sklearn.model_selection as ms
m = merge_asof(a, b, on="ts", direction="forward")
q = qcut(this_df["x"], 4)
X1, X2 = ms.train_test_split(X, test_size=0.2)
p = pl_df.fill_null(strategy="backward")
"#;
    let f4 = scan_python_source("unified.py", unified_calls, None);
    let ids4: Vec<&str> = f4.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in ["TR005", "TR004", "TR007", "TR003"] {
        assert!(ids4.contains(&expected), "missing {expected} in {ids4:?}");
    }

    // 5. Hex non-zero commission=0x10 must NOT trigger TR011, and escaped newline preserves line numbers
    let lexer_edges = "msg = \"hello \\\nworld\"\nbt = Backtest(df, S, commission=0x10)\ndf['x'] = df['c'].bfill()\n";
    let f5 = scan_python_source("lexer.py", lexer_edges, None);
    assert_eq!(
        f5.len(),
        1,
        "expected only TR003 (not TR011 on 0x10): {f5:?}"
    );
    assert_eq!(f5[0].rule_id, "TR003");
    assert_eq!(
        f5[0].line, 4,
        "escaped newline must preserve accurate line number"
    );

    // 6. SARIF RFC3986 URI normalization (Windows absolute & relative paths)
    let rep = thermo_referee::ScanReport {
        files_scanned: 2,
        lines_scanned: 10,
        elapsed_ms: 0.5,
        critical_count: 2,
        high_count: 0,
        medium_count: 0,
        skipped_files: Vec::new(),
        findings: vec![
            thermo_referee::Finding {
                rule_id: "TR003".to_owned(),
                slug: "backward-fill-imputation".to_owned(),
                severity: Severity::Critical,
                file: "C:/dev/repo/my file.py".to_owned(),
                cell_index: None,
                line: 2,
                col: 1,
                message: "bfill".to_owned(),
                remediation: "ffill".to_owned(),
                snippet: "x.bfill()".to_owned(),
            },
            thermo_referee::Finding {
                rule_id: "TR002".to_owned(),
                slug: "centered-rolling-window".to_owned(),
                severity: Severity::Critical,
                file: "examples/test.py".to_owned(),
                cell_index: None,
                line: 3,
                col: 1,
                message: "center".to_owned(),
                remediation: "remove".to_owned(),
                snippet: "rolling(20, center=True)".to_owned(),
            },
        ],
    };
    let sarif = render_sarif(&rep);
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "file:///C:/dev/repo/my%20file.py"
    );
    assert_eq!(
        sarif["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
        "%SRCROOT%"
    );
}

#[test]
fn inline_ignore_directives_and_ipynb_notebook_scanning_work() {
    let ignored_src = r#"
df["a"] = df["close"].shift(-1)  # thermo-referee: ignore TR001
df["b"] = df["close"].bfill()    # noqa: TR003
"#;
    let f_ign = scan_python_source("ignored.py", ignored_src, None);
    assert!(
        f_ign.is_empty(),
        "expected inline ignore to suppress both: {f_ign:?}"
    );

    let nb = r#"{
      "cells": [
        {
          "cell_type": "markdown",
          "source": ["Never use `df.shift(-1)` or `.bfill()` in markdown!"]
        },
        {
          "cell_type": "code",
          "source": ["%%bash\necho df.bfill()\n"]
        },
        {
          "cell_type": "code",
          "source": [
            "%matplotlib inline\n",
            "df['ma'] = df['close'].rolling(10, center=True).mean()\n",
            "df['clean'] = df['close'].ffill()\n"
          ]
        }
      ]
    }"#;
    let parsed = scan_ipynb_source("research.ipynb", nb);
    let Ok((findings, lines)) = parsed else {
        panic!("expected valid ipynb parse");
    };
    assert_eq!(lines, 3);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "TR002");
    assert_eq!(findings[0].cell_index, Some(3));
    assert_eq!(findings[0].line, 2);

    let report = thermo_referee::ScanReport {
        files_scanned: 1,
        lines_scanned: lines,
        elapsed_ms: 0.42,
        critical_count: 1,
        high_count: 0,
        medium_count: 0,
        skipped_files: Vec::new(),
        findings,
    };
    assert!(report.has_at_or_above(Severity::Critical));
    let human = render_human(&report);
    assert!(human.contains("research.ipynb[cell 3]:2:"));
    let sarif = render_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "TR002");
}

#[test]
fn hundred_file_in_memory_corpus_achieves_100pct_precision_and_recall() {
    let leaky = "import pandas as pd\ndf['s'] = df['c'].rolling(20, center=True).mean()\n";
    let clean = "import pandas as pd\ndf['s'] = df['c'].rolling(20).mean().shift(1)\n";
    let mut tp = 0usize;
    let mut fp = 0usize;
    for i in 0..50usize {
        if !scan_python_source(&format!("leaky_{i}.py"), leaky, None).is_empty() {
            tp += 1;
        }
        if !scan_python_source(&format!("clean_{i}.py"), clean, None).is_empty() {
            fp += 1;
        }
    }
    assert_eq!(tp, 50);
    assert_eq!(fp, 0);
}

#[test]
fn real_world_field_audit_fp_regressions_stay_clean() {
    let field_fp_patterns = r#"
# 1. PyTorch PPO RL minibatch advantage normalization (FinRL)
advantages = (advantages - advantages.mean()) / (advantages.std(dim=0) + 1e-5)

# 2. Explicit fixed bins in post-backtest pd.cut (vectorbt)
classes = pd.cut(holding_returns, bins=fixed_bins, right=True)

# 3. Transposed rolling cross-sectional rank (quantstats)
rank = multi_shift(prices, window).T.rank(pct=True).T

# 4. Library function signature default fees=0.0 (vectorbt)
def from_signals(close, entries, exits, fees=0.0, slippage=0.0):
    return None

# 5. Config/dict containing mean/std lambdas (vectorbt)
_metrics = Config(
    mean_ret=dict(calc_func=lambda x: (x - 1).mean()),
    std_ret=dict(calc_func=lambda x: x.std() / 100),
)
"#;
    let findings = scan_python_source("field_fp_clean.py", field_fp_patterns, None);
    assert!(
        findings.is_empty(),
        "real-world field FP patterns must remain clean: {findings:#?}"
    );
}

#[test]
fn multiline_zscore_locals_and_cross_cell_ipynb_context_work() {
    // Multi-line split full-sample z-score MUST trigger TR004
    let multiline_leaky = r#"
mu = df["close"].mean()
sd = df["close"].std()
z = (df["close"] - mu) / sd
"#;
    let f_ml = scan_python_source("ml_z.py", multiline_leaky, None);
    assert!(
        f_ml.iter().any(|f| f.rule_id == "TR004"),
        "multi-line split z-score must trigger TR004: {f_ml:?}"
    );

    // Multi-line causal expanding z-score MUST stay clean
    let multiline_clean = r#"
mu = df["close"].expanding(60).mean()
sd = df["close"].expanding(60).std()
z = (df["close"] - mu) / sd
"#;
    assert!(scan_python_source("ml_z_clean.py", multiline_clean, None).is_empty());

    // Cross-cell .ipynb continuity: Cell 1 lags `signal`, Cell 2 multiplies `signal * returns` -> 0 FP!
    // Cell 3 computes global `mu`/`sd`, Cell 4 divides `(close - mu) / sd` -> TR004 caught across cells!
    let nb = r#"{
      "cells": [
        {"cell_type": "code", "source": ["df['signal'] = raw.shift(1)\n"]},
        {"cell_type": "code", "source": ["df['pnl'] = df['signal'] * df['returns']\n"]},
        {"cell_type": "code", "source": ["mu = df['close'].mean()\nsd = df['close'].std()\n"]},
        {"cell_type": "code", "source": ["z = (df['close'] - mu) / sd\n"]}
      ]
    }"#;
    let Ok((f_nb, _)) = scan_ipynb_source("cross_cell.ipynb", nb) else {
        panic!("valid ipynb");
    };
    assert_eq!(
        f_nb.len(),
        1,
        "expected only cross-cell TR004, no TR006 FP: {f_nb:?}"
    );
    assert_eq!(f_nb[0].rule_id, "TR004");
    assert_eq!(f_nb[0].cell_index, Some(4));
}

#[test]
fn opus_audit_scanner_regressions_split_latch_concat_tr006_backfill_and_cut() {
    // 1. Earlier TimeSeriesSplit MUST NOT mute subsequent unsplit fit_transform or pd.concat([X_train, X_test])!
    let leaky = r#"
from sklearn.model_selection import TimeSeriesSplit
tscv = TimeSeriesSplit(n_splits=5)
X_scaled = scaler.fit_transform(X_all)
X_concat = scaler.fit_transform(pd.concat([X_train, X_test]))
scaler.fit(X_all)
df["pnl_bad"] = df["signal"] * df["returns"].shift(1)
df["x"] = df["close"].backfill()
"#;
    let f = scan_python_source("opus_leaks.py", leaky, None);
    let ids: Vec<&str> = f.iter().map(|x| x.rule_id.as_str()).collect();
    assert_eq!(
        ids.iter().filter(|&&id| id == "TR004").count(),
        3,
        "expected 3 TR004s: {f:?}"
    );
    assert!(
        ids.contains(&"TR006"),
        "signal * returns.shift(1) must trigger TR006: {f:?}"
    );
    assert!(
        ids.contains(&"TR003"),
        ".backfill() must trigger TR003: {f:?}"
    );

    // 2. Clean patterns that Opus identified as FPs must stay clean!
    let clean = r#"
sig = raw.shift(1)
sig = sig.fillna(0.0)
pnl_ok = sig * returns
pnl_fwd = signal * returns.shift(-1)
q_grp = df.groupby("date")["score"].transform(lambda s: pd.qcut(s, 5))
b_pos = pd.cut(df["val"], [0, 10, 20, 100])
"#;
    let fc = scan_python_source("opus_clean.py", clean, None);
    assert!(
        fc.is_empty(),
        "Opus clean regression cases must yield 0 FPs: {fc:#?}"
    );
}
