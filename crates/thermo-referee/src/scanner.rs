use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        }
    }

    #[must_use]
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleSpec {
    pub id: &'static str,
    pub slug: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
    pub remediation: &'static str,
}

pub const RULES: [RuleSpec; 12] = [
    RuleSpec {
        id: "TR001",
        slug: "future-negative-shift",
        severity: Severity::Critical,
        summary: "Future-peeking shift/lead used in feature or signal expression",
        remediation: "Use positive lag (.shift(1)) for features/signals; restrict negative shifts strictly to labeled target variables (e.g., y / target / fwd_ret) excluded from feature inputs.",
    },
    RuleSpec {
        id: "TR002",
        slug: "centered-rolling-window",
        severity: Severity::Critical,
        summary: "Centered rolling window (center=True) averages future observations into timestamp t",
        remediation: "Remove center=True so rolling() uses strictly causal trailing observations [t-w+1 .. t].",
    },
    RuleSpec {
        id: "TR003",
        slug: "backward-fill-imputation",
        severity: Severity::Critical,
        summary: "Backward fill or non-causal interpolation copies future values into past missing bars",
        remediation: "Replace .bfill() / method='bfill' / .fill_null(strategy='backward') / .interpolate() with causal forward fill (.ffill()) or an explicit missingness indicator.",
    },
    RuleSpec {
        id: "TR004",
        slug: "global-full-sample-transform",
        severity: Severity::Critical,
        summary: "Full-sample normalization, quantile binning, or scaler fit_transform leaks future distribution statistics",
        remediation: "Fit scalers strictly inside an sklearn Pipeline after chronological splitting, or compute causal rolling()/expanding() mean/std/rank.",
    },
    RuleSpec {
        id: "TR005",
        slug: "forward-or-nearest-asof-join",
        severity: Severity::Critical,
        summary: "Temporal as-of join with direction/strategy='forward' or 'nearest' matches past rows to future releases",
        remediation: "Set direction='backward' (pandas) or strategy='backward' (Polars) with explicit release_time_utc timestamps.",
    },
    RuleSpec {
        id: "TR006",
        slug: "unlagged-same-bar-execution",
        severity: Severity::High,
        summary: "Signal/position multiplied by same-bar returns without an explicit positive execution lag (.shift(1))",
        remediation: "Lag trading signals by at least one bar (signal.shift(1) * returns) or execute at next-bar open.",
    },
    RuleSpec {
        id: "TR007",
        slug: "non-chronological-cv-split",
        severity: Severity::High,
        summary: "Shuffled train_test_split or KFold mixes future bars into training folds on time-series data",
        remediation: "Use train_test_split(..., shuffle=False) or TimeSeriesSplit / Purged Embargoed K-Fold.",
    },
    RuleSpec {
        id: "TR008",
        slug: "unlagged-macro-or-fundamental-merge",
        severity: Severity::High,
        summary: "Exact-date merge with macro/fundamental/COT dataset ignores publication release lag and vintage revisions",
        remediation: "Join on actual publication release_time_utc using merge_asof(..., direction='backward') and Point-in-Time vintages (e.g., ALFRED).",
    },
    RuleSpec {
        id: "TR009",
        slug: "full-sample-survivorship-selection",
        severity: Severity::High,
        summary: "Full-sample top-K / bottom-K universe selection (nlargest/nsmallest) induces survivorship look-ahead bias",
        remediation: "Rank universe members strictly within a causal trailing rolling()/expanding() window before each rebalance date.",
    },
    RuleSpec {
        id: "TR010",
        slug: "opaque-llm-pretraining-leak",
        severity: Severity::High,
        summary: "Pretrained LLM or sentiment model invoked without an explicit pretraining_cutoff / knowledge_cutoff guard",
        remediation: "Enforce an explicit pretraining_cutoff_utc guard (test strictly after model cutoff) and record opaque_pretraining_cutoff_utc in thermo-referee DAG.",
    },
    RuleSpec {
        id: "TR011",
        slug: "zero-trading-costs",
        severity: Severity::Medium,
        summary: "Backtest explicitly sets zero commission, fees, or slippage",
        remediation: "Supply realistic exchange fee, half-spread, and market-impact slippage assumptions.",
    },
    RuleSpec {
        id: "TR012",
        slug: "uncorrected-grid-optimization",
        severity: Severity::Medium,
        summary: "Selection of maximum Sharpe/Sortino/CAGR across parameter grid without multiple-testing correction",
        remediation: "Gate selected strategy with Deflated Sharpe Ratio (DSR), JKP Empirical-Bayes shrinkage, or Ramdas (2023) E-Process (thermo-referee gate --family-size M).",
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub slug: String,
    pub severity: Severity,
    pub file: String,
    pub cell_index: Option<usize>,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub remediation: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub elapsed_ms: f64,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    #[serde(default)]
    pub skipped_files: Vec<String>,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    #[must_use]
    pub fn has_at_or_above(&self, min_sev: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= min_sev)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Number(String),
    Str(String),
    Symbol(char),
    Newline,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    line: usize,
    col: usize,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Pure-Rust Python lexer that strips comments, preserves exact 1-based `(line, col)` even across
/// escaped newlines and CRLF, lexes hex/bin/oct/scientific numeric literals cleanly, and captures
/// `# thermo-referee: ignore` / `# noqa` directives without letting unrelated `# noqa: E501` disable rules.
fn tokenize_python(source: &str) -> (Vec<Tok>, HashMap<usize, HashSet<String>>) {
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();
    let mut ignores: HashMap<usize, HashSet<String>> = HashMap::new();

    while i < n {
        let c = chars[i];
        if c == '\r' {
            i += 1;
            continue;
        }
        if c == '\n' {
            toks.push(Tok {
                kind: TokKind::Newline,
                line,
                col,
            });
            line += 1;
            col = 1;
            i += 1;
            continue;
        }
        if c == ' ' || c == '\t' {
            i += 1;
            col += 1;
            continue;
        }
        if c == '\\' && i + 1 < n && (chars[i + 1] == '\n' || chars[i + 1] == '\r') {
            i += 1;
            if i < n && chars[i] == '\r' {
                i += 1;
            }
            if i < n && chars[i] == '\n' {
                i += 1;
            }
            line += 1;
            col = 1;
            continue;
        }
        if c == '#' {
            let start = i;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            let comment: String = chars[start..i].iter().collect();
            parse_ignore_comment(line, &comment, &mut ignores);
            continue;
        }

        // String prefix check (r, f, b, u, rf, fr, br, rb)
        let mut str_prefix_len = 0usize;
        if matches!(c, 'r' | 'R' | 'f' | 'F' | 'b' | 'B' | 'u' | 'U') {
            if i + 1 < n && (chars[i + 1] == '\'' || chars[i + 1] == '"') {
                str_prefix_len = 1;
            } else if i + 2 < n
                && matches!(chars[i + 1], 'r' | 'R' | 'f' | 'F' | 'b' | 'B')
                && (chars[i + 2] == '\'' || chars[i + 2] == '"')
            {
                str_prefix_len = 2;
            }
        }

        if c == '\'' || c == '"' || str_prefix_len > 0 {
            let start_line = line;
            let start_col = col;
            i += str_prefix_len;
            col += str_prefix_len;
            let quote = chars[i];
            let triple = i + 2 < n && chars[i + 1] == quote && chars[i + 2] == quote;
            if triple {
                i += 3;
                col += 3;
            } else {
                i += 1;
                col += 1;
            }
            let mut val = String::new();
            while i < n {
                let ch = chars[i];
                if ch == '\\' && i + 1 < n {
                    let next = chars[i + 1];
                    if next == '\r' {
                        i += 2;
                        if i < n && chars[i] == '\n' {
                            i += 1;
                        }
                        line += 1;
                        col = 1;
                        continue;
                    }
                    if next == '\n' {
                        i += 2;
                        line += 1;
                        col = 1;
                        continue;
                    }
                    val.push(next);
                    i += 2;
                    col += 2;
                    continue;
                }
                if triple {
                    if i + 2 < n
                        && chars[i] == quote
                        && chars[i + 1] == quote
                        && chars[i + 2] == quote
                    {
                        i += 3;
                        col += 3;
                        break;
                    }
                } else if ch == quote {
                    i += 1;
                    col += 1;
                    break;
                }
                if ch == '\n' {
                    line += 1;
                    col = 1;
                    if !triple {
                        i += 1;
                        break;
                    }
                } else if ch != '\r' {
                    col += 1;
                }
                val.push(ch);
                i += 1;
            }
            toks.push(Tok {
                kind: TokKind::Str(val),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        if is_ident_start(c) {
            let start_col = col;
            let start = i;
            while i < n && is_ident_cont(chars[i]) {
                i += 1;
                col += 1;
            }
            let s: String = chars[start..i].iter().collect();
            toks.push(Tok {
                kind: TokKind::Ident(s),
                line,
                col: start_col,
            });
            continue;
        }

        if c.is_ascii_digit() {
            let start_col = col;
            let start = i;
            if c == '0' && i + 1 < n && matches!(chars[i + 1], 'x' | 'X' | 'b' | 'B' | 'o' | 'O') {
                i += 2;
                col += 2;
                while i < n && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
                    i += 1;
                    col += 1;
                }
            } else {
                while i < n && (chars[i].is_ascii_digit() || chars[i] == '.' || chars[i] == '_') {
                    i += 1;
                    col += 1;
                }
                if i < n && matches!(chars[i], 'e' | 'E') {
                    let mut j = i + 1;
                    if j < n && matches!(chars[j], '+' | '-') {
                        j += 1;
                    }
                    if j < n && chars[j].is_ascii_digit() {
                        col += j - i;
                        i = j;
                        while i < n && (chars[i].is_ascii_digit() || chars[i] == '_') {
                            i += 1;
                            col += 1;
                        }
                    }
                }
            }
            let s: String = chars[start..i].iter().collect();
            toks.push(Tok {
                kind: TokKind::Number(s),
                line,
                col: start_col,
            });
            continue;
        }

        toks.push(Tok {
            kind: TokKind::Symbol(c),
            line,
            col,
        });
        i += 1;
        col += 1;
    }

    (toks, ignores)
}

/// Parse `# thermo-referee: ignore [TR001, ...]` or `# noqa[: TR001, ...]`.
/// Unrelated lint suppressions like `# noqa: E501` or typos like `# thermo-referee: ignore TR01`
/// NEVER suppress `thermo-referee` rules!
fn parse_ignore_comment(line: usize, comment: &str, ignores: &mut HashMap<usize, HashSet<String>>) {
    let body = comment.trim_start_matches('#').trim();
    let lower = body.to_ascii_lowercase();

    let rest = if let Some(pos) = lower.find("thermo-referee:") {
        let after = body[pos + "thermo-referee:".len()..].trim_start();
        let after_l = after.to_ascii_lowercase();
        if let Some(stripped) = after_l.strip_prefix("ignore") {
            let offset = after.len() - stripped.len();
            Some(after[offset..].trim())
        } else {
            None
        }
    } else if lower == "noqa"
        || lower.starts_with("noqa:")
        || lower.starts_with("noqa ")
        || lower.starts_with("noqa\t")
    {
        Some(body["noqa".len()..].trim().trim_start_matches(':').trim())
    } else {
        None
    };

    let Some(codes_str) = rest else {
        return;
    };

    if codes_str.is_empty() {
        ignores.entry(line).or_default().insert("ALL".to_owned());
        return;
    }

    // Specific codes were listed: only honor valid `TR\d{3}` codes; ignore E501/F401/typos!
    for token in codes_str.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()) {
        let up = token.trim().to_ascii_uppercase();
        if up.starts_with("TR") && up.len() == 5 && up[2..].chars().all(|d| d.is_ascii_digit()) {
            ignores.entry(line).or_default().insert(up);
        }
    }
}

struct LogicalStmt {
    toks: Vec<Tok>,
}

fn group_statements(toks: Vec<Tok>) -> Vec<LogicalStmt> {
    let mut stmts = Vec::new();
    let mut cur = Vec::new();
    let mut depth = 0i32;

    for t in toks {
        match &t.kind {
            TokKind::Symbol('(' | '[' | '{') => {
                depth += 1;
                cur.push(t);
            }
            TokKind::Symbol(')' | ']' | '}') => {
                depth = (depth - 1).max(0);
                cur.push(t);
            }
            TokKind::Symbol(';') if depth == 0 => {
                if !cur.is_empty() {
                    stmts.push(LogicalStmt {
                        toks: std::mem::take(&mut cur),
                    });
                }
            }
            TokKind::Newline => {
                if depth == 0 && !cur.is_empty() {
                    stmts.push(LogicalStmt {
                        toks: std::mem::take(&mut cur),
                    });
                }
            }
            _ => cur.push(t),
        }
    }
    if !cur.is_empty() {
        stmts.push(LogicalStmt { toks: cur });
    }
    stmts
}

fn find_matching_paren(toks: &[Tok], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate().skip(open_idx) {
        match t.kind {
            TokKind::Symbol('(') => depth += 1,
            TokKind::Symbol(')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_ident(t: &Tok, expected: &str) -> bool {
    matches!(&t.kind, TokKind::Ident(s) if s == expected)
}

fn is_sym(t: &Tok, expected: char) -> bool {
    matches!(t.kind, TokKind::Symbol(c) if c == expected)
}

fn parse_numeric_f64(raw: &str) -> Option<f64> {
    let clean = raw.replace('_', "");
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok().map(|v| v as f64)
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        u64::from_str_radix(bin, 2).ok().map(|v| v as f64)
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        u64::from_str_radix(oct, 8).ok().map(|v| v as f64)
    } else {
        clean.parse::<f64>().ok()
    }
}

/// Strictly match explicit single-target label assignments (`y =`, `target =`, `df["target"] =`,
/// `df["fwd_ret"] =`). Rejects tuple/chained targets or feature names like `feature_target_enc`.
fn is_target_assignment_lhs(lhs: &[Tok]) -> bool {
    if lhs.is_empty() {
        return false;
    }
    // Reject tuple unpacking (`df["x"], df["target"] = ...`) or chained assignments
    let mut depth = 0i32;
    for t in lhs {
        match t.kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            TokKind::Symbol(',' | '=') if depth == 0 => return false,
            _ => {}
        }
    }
    const EXACT_TARGETS: [&str; 14] = [
        "y",
        "y_true",
        "y_target",
        "target",
        "targets",
        "label",
        "labels",
        "fwd_ret",
        "fwd_return",
        "fwd_returns",
        "forward_ret",
        "future_ret",
        "next_ret",
        "next_return",
    ];
    if let Some(key) = extract_lhs_var_key(lhs) {
        return EXACT_TARGETS.contains(&key.as_str());
    }
    false
}

fn find_top_level_assign(toks: &[Tok]) -> Option<usize> {
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate() {
        match t.kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            TokKind::Symbol('=') if depth == 0 => {
                let prev_op = i > 0
                    && matches!(
                        toks[i - 1].kind,
                        TokKind::Symbol('=' | '!' | '<' | '>' | ':')
                    );
                let next_eq = i + 1 < toks.len() && is_sym(&toks[i + 1], '=');
                if !prev_op && !next_eq {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn has_kwarg_bool(args: &[Tok], key: &str, expected: &str) -> bool {
    let mut depth = 0i32;
    for i in 0..args.len() {
        match args[i].kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            _ if depth == 0
                && i + 2 < args.len()
                && is_ident(&args[i], key)
                && is_sym(&args[i + 1], '=')
                && is_ident(&args[i + 2], expected) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn kwarg_str_value<'a>(args: &'a [Tok], key: &str) -> Option<&'a str> {
    let mut depth = 0i32;
    for i in 0..args.len() {
        match args[i].kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            _ if depth == 0
                && i + 2 < args.len()
                && is_ident(&args[i], key)
                && is_sym(&args[i + 1], '=') =>
            {
                if let TokKind::Str(s) = &args[i + 2].kind {
                    return Some(s.as_str());
                }
            }
            _ => {}
        }
    }
    None
}

/// Checks if a kwarg (`on=...` or `left_on=...`) holds a date-like string OR list containing one.
fn kwarg_contains_date_key(args: &[Tok], key: &str) -> bool {
    let mut depth = 0i32;
    for i in 0..args.len() {
        match args[i].kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            _ if depth == 0
                && i + 2 < args.len()
                && is_ident(&args[i], key)
                && is_sym(&args[i + 1], '=') =>
            {
                match &args[i + 2].kind {
                    TokKind::Str(s) => {
                        let l = s.to_ascii_lowercase();
                        if l.contains("date") || l.contains("month") || l.contains("period") {
                            return true;
                        }
                    }
                    TokKind::Symbol('[' | '(') => {
                        let mut j = i + 3;
                        while j < args.len() && !matches!(args[j].kind, TokKind::Symbol(']' | ')'))
                        {
                            if let TokKind::Str(s) = &args[j].kind {
                                let l = s.to_ascii_lowercase();
                                if l.contains("date") || l.contains("month") || l.contains("period")
                                {
                                    return true;
                                }
                            }
                            j += 1;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    false
}

fn kwarg_is_zero(args: &[Tok], key: &str) -> bool {
    let mut depth = 0i32;
    for i in 0..args.len() {
        match args[i].kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            _ if depth == 0
                && i + 2 < args.len()
                && is_ident(&args[i], key)
                && is_sym(&args[i + 1], '=') =>
            {
                if let TokKind::Number(num) = &args[i + 2].kind
                    && let Some(v) = parse_numeric_f64(num)
                    && v == 0.0
                {
                    return true;
                }
                if matches!(&args[i + 2].kind, TokKind::Ident(id) if id == "False" || id == "None")
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Checks if a `.shift(...)` / `.pct_change(...)` / `.diff(...)` argument slice specifies a
/// negative lag — supporting positional `-1`, parenthesized `(-1)`, expression `-k`, and keyword
/// `periods=-1` or Polars `n=-1`.
fn has_negative_shift_arg(args: &[Tok]) -> bool {
    if args.is_empty() {
        return false;
    }
    let check_expr = |slice: &[Tok]| -> bool {
        let mut s = slice;
        while s.len() >= 2 && is_sym(&s[0], '(') && is_sym(&s[s.len() - 1], ')') {
            s = &s[1..s.len() - 1];
        }
        if s.len() >= 2 && is_sym(&s[0], '-') {
            match &s[1].kind {
                TokKind::Number(num) => parse_numeric_f64(num).is_some_and(|v| v > 0.0),
                TokKind::Ident(_) => true,
                _ => false,
            }
        } else {
            false
        }
    };

    // Split top-level comma-separated args
    let mut depth = 0i32;
    let mut start = 0usize;
    for i in 0..=args.len() {
        let at_end = i == args.len();
        let is_comma = !at_end && depth == 0 && is_sym(&args[i], ',');
        if !at_end {
            match args[i].kind {
                TokKind::Symbol('(' | '[' | '{') => depth += 1,
                TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
                _ => {}
            }
        }
        if at_end || is_comma {
            let part = &args[start..i];
            if part.len() >= 3
                && (is_ident(&part[0], "periods") || is_ident(&part[0], "n"))
                && is_sym(&part[1], '=')
            {
                if check_expr(&part[2..]) {
                    return true;
                }
            } else if start == 0 && check_expr(part) {
                return true;
            }
            start = i + 1;
        }
    }
    false
}

/// Checks if a `.shift(...)` call at top level of an expression applies a positive lag
/// (`.shift()`, `.shift(1)`, `.shift(periods=1)`, `.shift(n=1)`).
fn is_positive_shift_args(args: &[Tok]) -> bool {
    if args.is_empty() {
        return true; // pandas default `.shift()` == `.shift(1)`
    }
    if let TokKind::Number(num) = &args[0].kind
        && parse_numeric_f64(num).is_some_and(|v| v >= 1.0)
    {
        return true;
    }
    if args.len() >= 3
        && (is_ident(&args[0], "periods") || is_ident(&args[0], "n"))
        && is_sym(&args[1], '=')
        && let TokKind::Number(num) = &args[2].kind
        && parse_numeric_f64(num).is_some_and(|v| v >= 1.0)
    {
        return true;
    }
    false
}

/// True ONLY when a top-level (depth-0) method call in `expr` is a positive `.shift(...)`
/// (e.g., `raw.shift(1)` or `raw.shift(1).fillna(0.0)`), NOT a nested `.shift(1)` inside
/// `np.where(close > close.shift(1), 1.0, -1.0)`.
fn top_level_has_positive_shift(expr: &[Tok]) -> bool {
    let mut depth = 0i32;
    for i in 0..expr.len() {
        match expr[i].kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            _ if depth == 0
                && i + 2 < expr.len()
                && is_sym(&expr[i], '.')
                && is_ident(&expr[i + 1], "shift")
                && is_sym(&expr[i + 2], '(') =>
            {
                let close =
                    find_matching_paren(expr, i + 2).unwrap_or(expr.len().saturating_sub(1));
                let args = if i + 3 <= close {
                    &expr[i + 3..close]
                } else {
                    &expr[0..0]
                };
                if is_positive_shift_args(args) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn stmt_has_causal_window(toks: &[Tok]) -> bool {
    toks.iter().any(|t| {
        matches!(
            &t.kind,
            TokKind::Ident(s) if matches!(s.as_str(), "rolling" | "expanding" | "ewm")
        )
    })
}

fn stmt_has_train_ident(toks: &[Tok]) -> bool {
    toks.iter().any(|t| match &t.kind {
        TokKind::Ident(s) => {
            let l = s.to_ascii_lowercase();
            l == "train"
                || l.starts_with("train_")
                || l.ends_with("_train")
                || l.contains("_train_")
                || l.contains("in_sample")
        }
        _ => false,
    })
}

/// True ONLY if `args` references a train-scoped identifier AND does NOT mix in test/val/full/concat.
fn args_strictly_train_scoped(args: &[Tok]) -> bool {
    if !stmt_has_train_ident(args) {
        return false;
    }
    !args.iter().any(|t| match &t.kind {
        TokKind::Ident(s) => {
            let l = s.to_ascii_lowercase();
            l == "concat"
                || l == "test"
                || l.starts_with("test_")
                || l.ends_with("_test")
                || l.contains("_test_")
                || l == "val"
                || l.starts_with("val_")
                || l.ends_with("_val")
                || l == "full"
                || l.ends_with("_full")
                || l.ends_with("_all")
        }
        _ => false,
    })
}

/// True if `pd.cut(x, [0, 10, 20])` or `pd.cut(x, bins=fixed_bins)` provides explicit bin edges.
fn cut_has_explicit_bins(args: &[Tok]) -> bool {
    if args.windows(3).any(|w| {
        is_ident(&w[0], "bins") && is_sym(&w[1], '=') && !matches!(w[2].kind, TokKind::Number(_))
    }) {
        return true;
    }
    // Check 2nd positional argument (after first top-level comma)
    let mut depth = 0i32;
    for (i, t) in args.iter().enumerate() {
        match t.kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => depth = (depth - 1).max(0),
            TokKind::Symbol(',') if depth == 0 => {
                if let Some(next) = args.get(i + 1) {
                    return matches!(next.kind, TokKind::Symbol('[' | '('));
                }
            }
            _ => {}
        }
    }
    false
}

fn term_has_negative_shift(expr: &[Tok]) -> bool {
    for i in 0..expr.len() {
        if i + 2 < expr.len()
            && is_sym(&expr[i], '.')
            && is_ident(&expr[i + 1], "shift")
            && is_sym(&expr[i + 2], '(')
        {
            let close = find_matching_paren(expr, i + 2).unwrap_or(expr.len().saturating_sub(1));
            let args = if i + 3 <= close {
                &expr[i + 3..close]
            } else {
                &expr[0..0]
            };
            if has_negative_shift_arg(args) {
                return true;
            }
        }
    }
    false
}

fn is_signal_like(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "signal"
            | "signals"
            | "sig"
            | "pos"
            | "position"
            | "positions"
            | "weight"
            | "weights"
            | "alloc"
    ) || l.ends_with("_signal")
        || l.ends_with("_sig")
        || l.ends_with("_pos")
        || l.ends_with("_position")
        || l.ends_with("_weight")
        || l.starts_with("signal_")
        || l.starts_with("pos_")
}

fn is_return_like(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "ret" | "rets" | "return" | "returns" | "daily_ret"
    ) || l.ends_with("_ret")
        || l.ends_with("_rets")
        || l.ends_with("_return")
        || l.ends_with("_returns")
        || l == "pct_change"
}

fn extract_lhs_var_key(lhs: &[Tok]) -> Option<String> {
    if lhs.len() == 1
        && let TokKind::Ident(id) = &lhs[0].kind
    {
        return Some(id.to_ascii_lowercase());
    }
    // df["signal"] -> "signal"
    for i in 0..lhs.len() {
        if i + 2 < lhs.len()
            && is_sym(&lhs[i], '[')
            && is_sym(&lhs[i + 2], ']')
            && let TokKind::Str(col) = &lhs[i + 1].kind
        {
            return Some(col.to_ascii_lowercase());
        }
    }
    None
}

fn rule_by_id(id: &str) -> RuleSpec {
    for r in RULES {
        if r.id == id {
            return r;
        }
    }
    RULES[0]
}

fn line_snippet(lines: &[&str], line_1based: usize) -> String {
    lines
        .get(line_1based.saturating_sub(1))
        .map(|s| s.trim().chars().take(120).collect())
        .unwrap_or_default()
}

fn is_ignored_in_span(
    ignores: &HashMap<usize, HashSet<String>>,
    start_line: usize,
    end_line: usize,
    rule_id: &str,
) -> bool {
    for ln in start_line..=end_line.max(start_line) {
        if ignores
            .get(&ln)
            .is_some_and(|set| set.contains("ALL") || set.contains(rule_id))
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<Finding>,
    ignores: &HashMap<usize, HashSet<String>>,
    file: &str,
    cell_index: Option<usize>,
    lines: &[&str],
    rule_id: &str,
    line: usize,
    col: usize,
    stmt_end_line: usize,
    detail: String,
) {
    if is_ignored_in_span(ignores, line, stmt_end_line, rule_id) {
        return;
    }
    let spec = rule_by_id(rule_id);
    out.push(Finding {
        rule_id: spec.id.to_owned(),
        slug: spec.slug.to_owned(),
        severity: spec.severity,
        file: file.to_owned(),
        cell_index,
        line,
        col,
        message: detail,
        remediation: spec.remediation.to_owned(),
        snippet: line_snippet(lines, line),
    });
}

fn has_word_token(s: &str, kw: &str) -> bool {
    s.split('_').any(|part| part == kw)
}

fn looks_like_macro_table(args: &[Tok]) -> bool {
    args.iter().any(|t| match &t.kind {
        TokKind::Ident(s) | TokKind::Str(s) => {
            let l = s.to_ascii_lowercase();
            has_word_token(&l, "cpi")
                || has_word_token(&l, "gdp")
                || has_word_token(&l, "payems")
                || has_word_token(&l, "payroll")
                || has_word_token(&l, "payrolls")
                || has_word_token(&l, "macro")
                || has_word_token(&l, "cot")
                || has_word_token(&l, "fred")
                || has_word_token(&l, "earnings")
                || has_word_token(&l, "fundamental")
                || has_word_token(&l, "fundamentals")
        }
        _ => false,
    })
}

fn is_llm_api_call_name(call_name: &str, receiver: Option<&str>) -> bool {
    let c = call_name.to_ascii_lowercase();
    if matches!(
        c.as_str(),
        "create"
            | "generate_content"
            | "from_pretrained"
            | "pipeline"
            | "complete"
            | "completion"
            | "chat"
            | "invoke"
            | "call_llm"
            | "ask_llm"
            | "query_llm"
    ) {
        return true;
    }
    if let Some(r) = receiver {
        let rl = r.to_ascii_lowercase();
        if rl.contains("openai")
            || rl.contains("anthropic")
            || rl.contains("gemini")
            || rl.contains("llm")
            || rl.contains("completions")
            || rl.contains("messages")
            || rl.contains("automodel")
        {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct ScanContext {
    lagged_vars: HashSet<String>,
    pipeline_vars: HashSet<String>,
    global_mean_vars: HashSet<String>,
    global_std_vars: HashSet<String>,
    chrono_split_seen: bool,
    in_loop_context: bool,
    has_pretraining_guard: bool,
    has_multiplicity_guard: bool,
}

/// Scan a single Python source string (either a `.py` file or an `.ipynb` code cell).
pub fn scan_python_source(
    file_label: &str,
    source: &str,
    cell_index: Option<usize>,
) -> Vec<Finding> {
    let mut ctx = ScanContext::default();
    scan_python_source_with_ctx(file_label, source, cell_index, &mut ctx)
}

fn scan_python_source_with_ctx(
    file_label: &str,
    source: &str,
    cell_index: Option<usize>,
    ctx: &mut ScanContext,
) -> Vec<Finding> {
    let raw_lines: Vec<&str> = source.lines().collect();
    let (toks, ignores) = tokenize_python(source);
    let stmts = group_statements(toks);

    if stmts.iter().any(|st| {
        !(st.toks.len() == 1 && matches!(st.toks[0].kind, TokKind::Str(_)))
            && !st.toks.iter().any(|t| is_ident(t, "None"))
            && st.toks.iter().any(|t| match &t.kind {
                TokKind::Ident(s) => {
                    let l = s.to_ascii_lowercase();
                    l.contains("pretraining_cutoff")
                        || l.contains("knowledge_cutoff")
                        || l.contains("pit_cutoff")
                }
                _ => false,
            })
    }) {
        ctx.has_pretraining_guard = true;
    }
    if stmts.iter().any(|st| {
        !(st.toks.len() == 1 && matches!(st.toks[0].kind, TokKind::Str(_)))
            && st.toks.iter().any(|t| match &t.kind {
                TokKind::Ident(s) => {
                    let l = s.to_ascii_lowercase();
                    l.contains("deflated_sharpe")
                        || has_word_token(&l, "dsr")
                        || l.contains("e_value")
                        || l.contains("e_process")
                        || has_word_token(&l, "eprocess")
                        || l.contains("bonferroni")
                        || l.contains("holdout")
                        || l.contains("walk_forward")
                }
                _ => false,
            })
    }) {
        ctx.has_multiplicity_guard = true;
    }

    let mut findings = Vec::new();
    let has_pretraining_guard = ctx.has_pretraining_guard;
    let has_multiplicity_guard = ctx.has_multiplicity_guard;

    for stmt in &stmts {
        let ts = &stmt.toks;
        if ts.is_empty() {
            continue;
        }
        if ts.len() == 1 && matches!(ts[0].kind, TokKind::Str(_)) {
            continue;
        }
        let stmt_end_line = ts.last().map_or(ts[0].line, |t| t.line);

        if is_ident(&ts[0], "for") {
            ctx.in_loop_context = true;
        }

        let assign_pos = find_top_level_assign(ts);
        let lhs = assign_pos.map_or(&ts[..0], |p| &ts[..p]);
        let rhs = assign_pos.map_or(ts.as_slice(), |p| &ts[p + 1..]);
        let target_lhs = is_target_assignment_lhs(lhs);

        // Update lagged_vars accurately: insert on top-level positive shift; preserve across safe
        // elementwise post-processing (`sig = sig.fillna(0)` / `.clip()` / `.astype()` / `.replace()`),
        // and evict on any other unshifted overwrite!
        if let Some(var_key) = extract_lhs_var_key(lhs) {
            let safe_self_postproc = ctx.lagged_vars.contains(&var_key)
                && rhs.iter().any(|t| match &t.kind {
                    TokKind::Ident(s) | TokKind::Str(s) => s.to_ascii_lowercase() == var_key,
                    _ => false,
                })
                && rhs.windows(2).any(|w| {
                    is_sym(&w[0], '.')
                        && matches!(
                            &w[1].kind,
                            TokKind::Ident(m) if matches!(m.as_str(), "fillna" | "clip" | "astype" | "replace" | "round" | "ffill")
                        )
                });
            if top_level_has_positive_shift(rhs) || safe_self_postproc {
                ctx.lagged_vars.insert(var_key.clone());
            } else {
                ctx.lagged_vars.remove(&var_key);
            }
            // Track multi-line full-sample mean/std locals (evict cleanly if reassigned with causal window!)
            let rhs_has_mean = rhs
                .windows(2)
                .any(|w| is_sym(&w[0], '.') && is_ident(&w[1], "mean"));
            let rhs_has_std = rhs
                .windows(2)
                .any(|w| is_sym(&w[0], '.') && is_ident(&w[1], "std"));
            let causal_or_train = stmt_has_causal_window(rhs) || args_strictly_train_scoped(rhs);
            if rhs_has_mean && !rhs_has_std && !causal_or_train {
                ctx.global_mean_vars.insert(var_key.clone());
            } else {
                ctx.global_mean_vars.remove(&var_key);
            }
            if rhs_has_std && !rhs_has_mean && !causal_or_train {
                ctx.global_std_vars.insert(var_key.clone());
            } else {
                ctx.global_std_vars.remove(&var_key);
            }
            // Track variables explicitly bound to sklearn `Pipeline(...)`
            if rhs
                .iter()
                .any(|t| is_ident(t, "Pipeline") || is_ident(t, "make_pipeline"))
            {
                ctx.pipeline_vars.insert(var_key);
            }
        }

        // Unified scan of BOTH method calls (`obj.call(...)`) and free calls (`call(...)`)
        for i in 0..ts.len() {
            let (call_name, is_method, receiver, open_paren_idx, call_line, call_col) = if i + 2
                < ts.len()
                && is_sym(&ts[i], '.')
                && is_sym(&ts[i + 2], '(')
                && let TokKind::Ident(m) = &ts[i + 1].kind
            {
                let recv = if i > 0
                    && let TokKind::Ident(r) = &ts[i - 1].kind
                {
                    Some(r.as_str())
                } else {
                    None
                };
                (m.as_str(), true, recv, i + 2, ts[i + 1].line, ts[i + 1].col)
            } else if i + 1 < ts.len()
                && (i == 0 || !is_sym(&ts[i - 1], '.'))
                && is_sym(&ts[i + 1], '(')
                && let TokKind::Ident(f) = &ts[i].kind
            {
                (f.as_str(), false, None, i + 1, ts[i].line, ts[i].col)
            } else {
                continue;
            };

            let close =
                find_matching_paren(ts, open_paren_idx).unwrap_or(ts.len().saturating_sub(1));
            let args = if open_paren_idx < close {
                &ts[open_paren_idx + 1..close]
            } else {
                &ts[0..0]
            };

            // Track chronological splits ONLY when actually called with safe settings
            if call_name == "TimeSeriesSplit"
                || (call_name == "train_test_split" && has_kwarg_bool(args, "shuffle", "False"))
            {
                ctx.chrono_split_seen = true;
            }

            // TR001: Negative shift/pct_change/diff or Polars lead
            // Exempt explicit target LHS (`y = ...`) AND valid forward-return PnL attribution (`signal * returns.shift(-1)`)
            let is_fwd_return_pnl = call_name == "shift"
                && ts.iter().any(|t| is_sym(t, '*'))
                && extract_signal_name(rhs).is_some()
                && receiver.is_some_and(is_return_like);
            if is_method
                && matches!(call_name, "shift" | "pct_change" | "diff")
                && !target_lhs
                && !is_fwd_return_pnl
                && has_negative_shift_arg(args)
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR001",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!(
                        "Future-peeking `.{call_name}(-N)` in non-target expression pulls future bars into time t"
                    ),
                );
            }
            if is_method && call_name == "lead" && !target_lhs {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR001",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "Future-peeking `.lead()` in non-target expression pulls future rows into time t".to_owned(),
                );
            }

            // TR002: Centered rolling window
            if is_method && call_name == "rolling" && has_kwarg_bool(args, "center", "True") {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR002",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "`.rolling(..., center=True)` uses future observations inside the current window".to_owned(),
                );
            }

            // TR003: Backward fill / `.backfill()` / Polars fill_null(strategy="backward") / non-causal interpolate
            if is_method && matches!(call_name, "bfill" | "backfill" | "backward_fill") {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR003",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!("`.{call_name}()` propagates future values backward into missing bars"),
                );
            } else if is_method
                && call_name == "fillna"
                && let Some(m) = kwarg_str_value(args, "method")
                && matches!(m.to_ascii_lowercase().as_str(), "bfill" | "backfill")
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR003",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!("`.fillna(method='{m}')` propagates future values backward"),
                );
            } else if is_method
                && call_name == "fill_null"
                && let Some(m) = kwarg_str_value(args, "strategy")
                && matches!(m.to_ascii_lowercase().as_str(), "backward" | "bfill")
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR003",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!("`.fill_null(strategy='{m}')` propagates future values backward"),
                );
            } else if is_method && call_name == "interpolate" {
                let is_torch_nn = receiver.is_some_and(|r| {
                    let rl = r.to_ascii_lowercase();
                    rl == "f" || rl == "functional"
                });
                let causal = kwarg_str_value(args, "method")
                    .is_some_and(|m| matches!(m.to_ascii_lowercase().as_str(), "pad" | "ffill"));
                if !causal && !is_torch_nn {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR003",
                        call_line,
                        call_col,
                        stmt_end_line,
                        "`.interpolate()` uses future endpoints to fill missing timestamps"
                            .to_owned(),
                    );
                }
            }

            // TR004: Global fit_transform / scaler.fit / qcut / cut / full-series rank
            // Note: we intentionally do NOT mute TR004 globally after an earlier split (a file can
            // still leak by scaling an unsplit matrix before CV or in a later cell!).
            if is_method && call_name == "fit_transform" {
                let is_pipe_recv = receiver.is_some_and(|r| {
                    let rl = r.to_ascii_lowercase();
                    ctx.pipeline_vars.contains(&rl) || rl.contains("pipe")
                });
                if !args_strictly_train_scoped(args) && !is_pipe_recv {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR004",
                        call_line,
                        call_col,
                        stmt_end_line,
                        "`.fit_transform()` called on unsplit data leaks future statistics into training/earlier bars".to_owned(),
                    );
                }
            }
            if is_method && call_name == "fit" {
                let is_scaler_recv = receiver.is_some_and(|r| {
                    let rl = r.to_ascii_lowercase();
                    rl.contains("scaler")
                        || rl.contains("imputer")
                        || rl.contains("normalizer")
                        || rl.contains("pca")
                        || rl.contains("quantile")
                });
                if is_scaler_recv && !args.is_empty() && !args_strictly_train_scoped(args) {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR004",
                        call_line,
                        call_col,
                        stmt_end_line,
                        "Scaler/transformer `.fit()` called on unsplit data leaks future statistics".to_owned(),
                    );
                }
            }
            if call_name == "qcut"
                && !stmt_has_causal_window(ts)
                && !args_strictly_train_scoped(args)
                && !ts.iter().any(|t| is_ident(t, "groupby"))
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR004",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "`qcut()` computes full-sample quantile boundaries using future observations"
                        .to_owned(),
                );
            }
            if call_name == "cut"
                && !stmt_has_causal_window(ts)
                && !args_strictly_train_scoped(args)
                && !ts.iter().any(|t| is_ident(t, "groupby"))
                && !cut_has_explicit_bins(args)
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR004",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "`cut()` with data-derived bins computes full-sample boundaries using future min/max"
                        .to_owned(),
                );
            }
            if is_method
                && call_name == "rank"
                && has_kwarg_bool(args, "pct", "True")
                && !stmt_has_causal_window(ts)
                && !ts.iter().any(|t| is_ident(t, "groupby"))
                && !(i >= 2 && is_sym(&ts[i - 2], '.') && is_ident(&ts[i - 1], "T"))
                && !args.windows(3).any(|w| {
                    is_ident(&w[0], "axis")
                        && is_sym(&w[1], '=')
                        && (matches!(&w[2].kind, TokKind::Number(n) if n == "1")
                            || matches!(&w[2].kind, TokKind::Str(s) if s == "columns"))
                })
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR004",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "Time-series `.rank(pct=True)` without `.rolling()`/`.expanding()` (or `axis=1`/`groupby`) ranks against future values".to_owned(),
                );
            }

            // TR005: merge_asof / join_asof (both `pd.merge_asof` and `from pandas import merge_asof`)
            if matches!(call_name, "merge_asof" | "join_asof") {
                let bad_dir = kwarg_str_value(args, "direction")
                    .or_else(|| kwarg_str_value(args, "strategy"))
                    .filter(|v| matches!(v.to_ascii_lowercase().as_str(), "forward" | "nearest"));
                if let Some(dir) = bad_dir {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR005",
                        call_line,
                        call_col,
                        stmt_end_line,
                        format!(
                            "`{call_name}(..., direction/strategy='{dir}')` matches past rows to future timestamps"
                        ),
                    );
                }
            }

            // TR007: train_test_split without shuffle=False, or KFold/StratifiedKFold (free or module-prefixed)
            if call_name == "train_test_split" && !has_kwarg_bool(args, "shuffle", "False") {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR007",
                    call_line,
                    call_col,
                    stmt_end_line,
                    "`train_test_split()` defaults to `shuffle=True`, mixing future bars into training data".to_owned(),
                );
            }
            if matches!(call_name, "KFold" | "StratifiedKFold") {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR007",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!(
                        "`{call_name}()` performs non-chronological cross-validation on time-series data"
                    ),
                );
            }

            // TR008: exact-date merge on macro/fundamental/COT table (both `pd.merge` and `merge(...)`)
            if call_name == "merge" {
                let joins_on_date =
                    kwarg_contains_date_key(args, "on") || kwarg_contains_date_key(args, "left_on");
                let macro_table = looks_like_macro_table(args);
                let has_release = args.iter().any(|t| match &t.kind {
                    TokKind::Ident(s) | TokKind::Str(s) => {
                        let l = s.to_ascii_lowercase();
                        l.contains("release") || l.contains("vintage") || l.contains("pub_date")
                    }
                    _ => false,
                });
                if joins_on_date && macro_table && !has_release {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR008",
                        call_line,
                        call_col,
                        stmt_end_line,
                        "Exact-date `merge()` on macro/fundamental/COT data ignores publication release lag and vintage revisions".to_owned(),
                    );
                }
            }

            // TR009: Full-sample nlargest/nsmallest survivorship selection
            if is_method
                && matches!(call_name, "nlargest" | "nsmallest")
                && !stmt_has_causal_window(ts)
                && !stmt_has_train_ident(ts)
                && !ts
                    .iter()
                    .any(|t| is_ident(t, "iloc") || is_ident(t, "loc") || is_sym(t, ':'))
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR009",
                    call_line,
                    call_col,
                    stmt_end_line,
                    format!(
                        "Full-sample `.{call_name}()` selects winning/losing assets using future performance (survivorship look-ahead)"
                    ),
                );
            }

            // TR010: Pretrained LLM / sentiment model call without pretraining_cutoff guard
            if !has_pretraining_guard && is_llm_api_call_name(call_name, receiver) {
                let is_hf_sentiment = call_name == "pipeline"
                    && args.iter().any(|t| {
                        matches!(&t.kind, TokKind::Str(s) if s.to_ascii_lowercase().contains("sentiment"))
                    });
                let is_llm_model_arg = args.iter().any(|t| match &t.kind {
                    TokKind::Str(s) => {
                        let l = s.to_ascii_lowercase();
                        l.starts_with("gpt-")
                            || l.starts_with("claude-")
                            || l.starts_with("gemini-")
                            || l.contains("finbert")
                    }
                    _ => false,
                });
                if is_hf_sentiment || is_llm_model_arg {
                    push_finding(
                        &mut findings,
                        &ignores,
                        file_label,
                        cell_index,
                        &raw_lines,
                        "TR010",
                        call_line,
                        call_col,
                        stmt_end_line,
                        "Pretrained LLM/sentiment model invoked without an explicit `pretraining_cutoff` guard (Glasserman & Lin 2024; Sarkar & Vafa 2025)".to_owned(),
                    );
                }
            }

            // TR011: Zero trading costs kwargs (skip function signatures `def foo(..., fees=0.0):`)
            if !is_ident(&ts[0], "def") && !is_ident(&ts[0], "async") {
                for fee_key in ["commission", "fees", "fee", "slippage"] {
                    if kwarg_is_zero(args, fee_key) {
                        push_finding(
                            &mut findings,
                            &ignores,
                            file_label,
                            cell_index,
                            &raw_lines,
                            "TR011",
                            call_line,
                            call_col,
                            stmt_end_line,
                            format!("`{call_name}()` sets `{fee_key}=0` (zero-friction backtest)"),
                        );
                    }
                }
            }
        }

        // TR004 (Global z-score formula): requires `.mean()`, `.std()`, subtraction `-`, AND top-level `/`
        // Excludes dict/Config definitions, scalar Sharpe formulas, and PyTorch RL minibatch `advantages` normalization.
        let has_mean = ts
            .windows(2)
            .any(|w| is_sym(&w[0], '.') && is_ident(&w[1], "mean"))
            || rhs.iter().any(|t| {
                matches!(&t.kind, TokKind::Ident(s) if ctx.global_mean_vars.contains(&s.to_ascii_lowercase()))
            });
        let has_std = ts
            .windows(2)
            .any(|w| is_sym(&w[0], '.') && is_ident(&w[1], "std"))
            || rhs.iter().any(|t| {
                matches!(&t.kind, TokKind::Ident(s) if ctx.global_std_vars.contains(&s.to_ascii_lowercase()))
            });
        let has_sub = ts.iter().any(|t| is_sym(t, '-'));
        let has_top_level_div = {
            let mut d = 0i32;
            let mut found = false;
            for t in rhs {
                match t.kind {
                    TokKind::Symbol('(' | '[' | '{') => d += 1,
                    TokKind::Symbol(')' | ']' | '}') => d = (d - 1).max(0),
                    TokKind::Symbol('/') if d == 0 => {
                        found = true;
                        break;
                    }
                    _ => {}
                }
            }
            found
        };
        let is_rl_minibatch_norm = lhs.iter().any(|t| match &t.kind {
            TokKind::Ident(s) | TokKind::Str(s) => {
                let l = s.to_ascii_lowercase();
                l.contains("advantage") || l == "adv"
            }
            _ => false,
        }) || ts
            .windows(2)
            .any(|w| is_ident(&w[0], "dim") && is_sym(&w[1], '='));
        if has_mean
            && has_std
            && has_sub
            && has_top_level_div
            && !is_rl_minibatch_norm
            && !stmt_has_causal_window(ts)
            && !args_strictly_train_scoped(rhs)
        {
            let is_sharpe_calc = lhs.iter().any(|t| match &t.kind {
                TokKind::Ident(s) | TokKind::Str(s) => {
                    let l = s.to_ascii_lowercase();
                    l.contains("sharpe") || has_word_token(&l, "sr") || has_word_token(&l, "ir")
                }
                _ => false,
            }) || ts.iter().any(|t| {
                matches!(&t.kind, TokKind::Number(n) if n == "252" || n == "365" || n == "365.25")
            });
            if !is_sharpe_calc {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR004",
                    ts[0].line,
                    ts[0].col,
                    stmt_end_line,
                    "Full-sample z-score `(x - x.mean()) / x.std()` leaks future mean and volatility into earlier bars".to_owned(),
                );
            }
        }

        // TR006: Unlagged same-bar execution (`signal * returns` scoped strictly to `*` operands!)
        for (mi, t) in rhs.iter().enumerate() {
            if !is_sym(t, '*') {
                continue;
            }
            if (mi > 0 && is_sym(&rhs[mi - 1], '*'))
                || (mi + 1 < rhs.len() && is_sym(&rhs[mi + 1], '*'))
            {
                continue;
            }
            // Isolate only the immediate multiplicative term around `*` (stop at `+`, `-`, `,` at depth 0)
            let left_term = extract_left_mul_term(rhs, mi);
            let right_term = extract_right_mul_term(rhs, mi);

            let left_sig = extract_signal_name(left_term);
            let right_ret = has_return_ref(right_term);
            let right_sig = extract_signal_name(right_term);
            let left_ret = has_return_ref(left_term);

            // Only suppress TR006 if the SIGNAL operand itself is shifted positively OR the RETURN
            // operand is shifted negatively (`signal * returns.shift(-1)` = next-bar return attribution).
            // Never suppress `signal * returns.shift(1)`!
            let (offending_sig, sig_term, ret_term) =
                if let (Some(sig), true) = (&left_sig, right_ret) {
                    (Some(sig.as_str()), left_term, right_term)
                } else if let (Some(sig), true) = (&right_sig, left_ret) {
                    (Some(sig.as_str()), right_term, left_term)
                } else {
                    (None, &rhs[0..0], &rhs[0..0])
                };

            if top_level_has_positive_shift(sig_term) || term_has_negative_shift(ret_term) {
                continue;
            }

            if let Some(sig_name) = offending_sig
                && !ctx.lagged_vars.contains(sig_name)
            {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR006",
                    t.line,
                    t.col,
                    stmt_end_line,
                    format!(
                        "Unlagged signal `{sig_name}` multiplied by same-bar returns without `.shift(1)` executes on bar t close using bar t close"
                    ),
                );
                break;
            }
        }

        // TR012: Uncorrected grid selection (`max(sharpes)` / `idxmax()` after loop OR generator `max(sharpe(w) for w in ...)`)
        let has_gen_for = ts.iter().any(|t| is_ident(t, "for"));
        if (ctx.in_loop_context || has_gen_for) && !has_multiplicity_guard {
            let picks_best_sharpe = ts.iter().enumerate().any(|(idx, t)| {
                if !matches!(&t.kind, TokKind::Ident(s) if matches!(s.as_str(), "idxmax" | "argmax" | "max"))
                {
                    return false;
                }
                // Exclude simple 2-arg numeric floor like `max(sharpe, 0.0)`
                if is_ident(t, "max") && idx + 1 < ts.len() && is_sym(&ts[idx + 1], '(') {
                    let close =
                        find_matching_paren(ts, idx + 1).unwrap_or(ts.len().saturating_sub(1));
                    let call_args = if idx + 2 <= close {
                        &ts[idx + 2..close]
                    } else {
                        &ts[0..0]
                    };
                    let has_comma_num = call_args.windows(2).any(|w| {
                        is_sym(&w[0], ',') && matches!(w[1].kind, TokKind::Number(_))
                    });
                    if has_comma_num && !call_args.iter().any(|x| is_ident(x, "for")) {
                        return false;
                    }
                }
                true
            }) && ts.iter().any(|t| match &t.kind {
                TokKind::Ident(s) | TokKind::Str(s) => {
                    let l = s.to_ascii_lowercase();
                    l.contains("sharpe") || l.contains("sortino") || l.contains("calmar")
                }
                _ => false,
            });
            if picks_best_sharpe {
                push_finding(
                    &mut findings,
                    &ignores,
                    file_label,
                    cell_index,
                    &raw_lines,
                    "TR012",
                    ts[0].line,
                    ts[0].col,
                    stmt_end_line,
                    "Selecting maximum Sharpe/Sortino across parameter grid without DSR, JKP shrinkage, or E-Process multiplicity control".to_owned(),
                );
            }
        }
    }

    findings
}

fn extract_left_mul_term(rhs: &[Tok], mul_idx: usize) -> &[Tok] {
    let mut depth = 0i32;
    let mut start = 0usize;
    for i in (0..mul_idx).rev() {
        match rhs[i].kind {
            TokKind::Symbol(')' | ']' | '}') => depth += 1,
            TokKind::Symbol('(' | '[' | '{') => {
                if depth == 0 {
                    start = i + 1;
                    break;
                }
                depth -= 1;
            }
            TokKind::Symbol('+' | '-' | ',') if depth == 0 => {
                start = i + 1;
                break;
            }
            _ => {}
        }
    }
    &rhs[start..mul_idx]
}

fn extract_right_mul_term(rhs: &[Tok], mul_idx: usize) -> &[Tok] {
    let mut depth = 0i32;
    let mut end = rhs.len();
    for (i, t) in rhs.iter().enumerate().skip(mul_idx + 1) {
        match t.kind {
            TokKind::Symbol('(' | '[' | '{') => depth += 1,
            TokKind::Symbol(')' | ']' | '}') => {
                if depth == 0 {
                    end = i;
                    break;
                }
                depth -= 1;
            }
            TokKind::Symbol('+' | '-' | ',') if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    &rhs[mul_idx + 1..end]
}

fn extract_signal_name(slice: &[Tok]) -> Option<String> {
    for t in slice.iter().rev() {
        match &t.kind {
            TokKind::Ident(s) if is_signal_like(s) => return Some(s.to_ascii_lowercase()),
            TokKind::Str(s) if is_signal_like(s) => return Some(s.to_ascii_lowercase()),
            _ => {}
        }
    }
    None
}

fn has_return_ref(slice: &[Tok]) -> bool {
    slice.iter().any(|t| match &t.kind {
        TokKind::Ident(s) | TokKind::Str(s) => is_return_like(s),
        _ => false,
    })
}

/// Scan a `.ipynb` Jupyter Notebook JSON string across all Python code cells.
pub fn scan_ipynb_source(
    file_label: &str,
    raw_json: &str,
) -> Result<(Vec<Finding>, usize), String> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|e| format!("invalid ipynb JSON '{file_label}': {e}"))?;
    let Some(cells) = parsed.get("cells").and_then(Value::as_array) else {
        return Ok((Vec::new(), 0));
    };
    let mut all = Vec::new();
    let mut total_lines = 0usize;
    let mut ctx = ScanContext::default();
    for (idx, cell) in cells.iter().enumerate() {
        if cell.get("cell_type").and_then(Value::as_str) != Some("code") {
            continue;
        }
        let code = match cell.get("source") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(arr)) => {
                let mut joined = String::new();
                for item in arr {
                    if let Some(line) = item.as_str() {
                        joined.push_str(line);
                    }
                }
                joined
            }
            _ => continue,
        };
        // Skip non-Python cell magics (`%%bash`, `%%sql`, `%%javascript`, `%%html`, `%%writefile`)
        if let Some(first_nonempty) = code.lines().map(str::trim_start).find(|l| !l.is_empty())
            && first_nonempty.starts_with("%%")
            && !first_nonempty.starts_with("%%time")
            && !first_nonempty.starts_with("%%capture")
        {
            continue;
        }
        let sanitized: String = code
            .lines()
            .map(|l| {
                let tr = l.trim_start();
                if tr.starts_with('%') || tr.starts_with('!') {
                    format!("# {l}")
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        total_lines = total_lines.saturating_add(sanitized.lines().count());
        let mut cell_findings =
            scan_python_source_with_ctx(file_label, &sanitized, Some(idx + 1), &mut ctx);
        all.append(&mut cell_findings);
    }
    Ok((all, total_lines))
}

fn is_test_path(p: &Path, is_dir: bool) -> bool {
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if is_dir {
        matches!(name.as_str(), "tests" | "unit_tests" | "test" | "__tests__")
    } else {
        name.starts_with("test_") || name.ends_with("_test.py") || name == "conftest.py"
    }
}

fn collect_target_files(
    root: &Path,
    include_tests: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    if !root.is_dir() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let entries = fs::read_dir(root)
        .map_err(|e| format!("failed to read directory '{}': {e}", root.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("directory traversal error in '{}': {e}", root.display()))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error for '{}': {e}", entry.path().display()))?;
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(
                name,
                ".git"
                    | "target"
                    | "node_modules"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | ".mypy_cache"
                    | ".ruff_cache"
                    | ".ipynb_checkpoints"
            ) || (!include_tests && is_test_path(&p, true))
            {
                continue;
            }
            collect_target_files(&p, include_tests, out)?;
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "py" | "ipynb")
            && (include_tests || !is_test_path(&p, false))
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Scan a file or directory recursively for Python (`.py`) and Jupyter Notebook (`.ipynb`) look-ahead leaks
/// (skips unit test suites by default; use [`scan_path_with_options`] to include tests).
pub fn scan_path(path: &Path) -> Result<ScanReport, String> {
    scan_path_with_options(path, false)
}

/// Scan a file or directory with explicit control over whether unit test files/directories are included.
pub fn scan_path_with_options(path: &Path, include_tests: bool) -> Result<ScanReport, String> {
    let t0 = Instant::now();
    let mut files = Vec::new();
    collect_target_files(path, include_tests, &mut files)?;
    files.sort();

    let mut findings = Vec::new();
    let mut skipped_files = Vec::new();
    let mut lines_scanned = 0usize;
    let mut files_scanned = 0usize;

    for f in &files {
        let label = f.to_string_lossy().replace('\\', "/");
        let Ok(raw) = fs::read_to_string(f) else {
            skipped_files.push(format!("{label} (unreadable or non-UTF-8)"));
            continue;
        };
        let is_ipynb = f
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipynb"));
        if is_ipynb {
            match scan_ipynb_source(&label, &raw) {
                Ok((mut cf, lns)) => {
                    files_scanned = files_scanned.saturating_add(1);
                    lines_scanned = lines_scanned.saturating_add(lns);
                    findings.append(&mut cf);
                }
                Err(e) => {
                    skipped_files.push(format!("{label} ({e})"));
                }
            }
        } else {
            files_scanned = files_scanned.saturating_add(1);
            lines_scanned = lines_scanned.saturating_add(raw.lines().count());
            let mut cf = scan_python_source(&label, &raw, None);
            findings.append(&mut cf);
        }
    }

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    Ok(ScanReport {
        files_scanned,
        lines_scanned,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        critical_count,
        high_count,
        medium_count,
        skipped_files,
        findings,
    })
}

/// Render Ruff-style human terminal output.
#[must_use]
pub fn render_human(report: &ScanReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let loc = match f.cell_index {
            Some(c) => format!("{}[cell {}]:{}:{}", f.file, c, f.line, f.col),
            None => format!("{}:{}:{}", f.file, f.line, f.col),
        };
        out.push_str(&format!(
            "[{}] {} ({}) {}\n  code: {}\n  fix : {}\n\n",
            f.severity.as_str(),
            f.rule_id,
            f.slug,
            loc,
            f.snippet,
            f.remediation
        ));
    }
    out.push_str(&format!(
        "Scanned {} file(s) ({} lines) in {:.2} ms — {} finding(s) [CRITICAL: {}, HIGH: {}, MEDIUM: {}]\n",
        report.files_scanned,
        report.lines_scanned,
        report.elapsed_ms,
        report.findings.len(),
        report.critical_count,
        report.high_count,
        report.medium_count
    ));
    out
}

fn encode_uri_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn sarif_artifact_location(file_path: &str) -> Value {
    let norm = file_path.replace('\\', "/");
    let bytes = norm.as_bytes();
    let is_win_abs = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if is_win_abs {
        let drive = &norm[..2];
        let rest = encode_uri_segment(&norm[2..]);
        json!({ "uri": format!("file:///{drive}{rest}") })
    } else if norm.starts_with('/') {
        json!({ "uri": format!("file://{}", encode_uri_segment(&norm)) })
    } else {
        let trimmed = norm.trim_start_matches("./");
        json!({
            "uri": encode_uri_segment(trimmed),
            "uriBaseId": "%SRCROOT%"
        })
    }
}

/// Render standard SARIF v2.1.0 JSON for direct GitHub Code Scanning / PR annotation upload.
#[must_use]
pub fn render_sarif(report: &ScanReport) -> Value {
    let rules_json: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.slug,
                "shortDescription": { "text": r.summary },
                "help": { "text": r.remediation },
                "defaultConfiguration": { "level": r.severity.sarif_level() }
            })
        })
        .collect();

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let msg = match f.cell_index {
                Some(c) => format!(
                    "[notebook cell {}, cell-line {}] {} Fix: {}",
                    c, f.line, f.message, f.remediation
                ),
                None => format!("{} Fix: {}", f.message, f.remediation),
            };
            let physical = if f.cell_index.is_some() {
                json!({
                    "artifactLocation": sarif_artifact_location(&f.file),
                    "region": { "startLine": 1, "startColumn": 1 }
                })
            } else {
                json!({
                    "artifactLocation": sarif_artifact_location(&f.file),
                    "region": {
                        "startLine": f.line.max(1),
                        "startColumn": f.col.max(1)
                    }
                })
            };
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": msg },
                "locations": [{ "physicalLocation": physical }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "thermo-referee",
                    "informationUri": "https://github.com/wndi1130-dot/thermo-core",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    })
}
