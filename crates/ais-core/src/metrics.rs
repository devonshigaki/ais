//! Code Quality Metrics (CCN & Maintainability Index)

use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FileMetricSummary {
    pub path: std::path::PathBuf,
    pub ccn: usize,
    pub mi: f64,
    pub loc: usize,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct QualityMetricsReport {
    pub max_ccn: usize,
    pub avg_ccn: f64,
    pub min_mi: f64,
    pub avg_mi: f64,
    pub total_loc: usize,
    pub files_scanned: usize,
    pub files_above_ccn_goal: Vec<FileMetricSummary>,
    pub files_below_mi_goal: Vec<FileMetricSummary>,
}

struct CcnStringState {
    in_string: bool,
    in_raw_rust_str: bool,
    string_quote: char,
    escaped: bool,
}

impl Default for CcnStringState {
    fn default() -> Self {
        Self {
            in_string: false,
            in_raw_rust_str: false,
            string_quote: ' ',
            escaped: false,
        }
    }
}

const SINGLE_LINE_COMMENT_PREFIXES: &[&str] = &["//", "--", "#", "*"];
const CCN_BRANCH_TOKENS: &[&str] = &[
    "if ", "match ", "while ", "for ", "&&", "||", "case ", "catch ", "elif ",
];
const CLOSURE_OR_PREFIXES: &[&str] = &["(", ",", "=", "{", ";", "move"];
const FALLBACK_OR_LITERALS: &[&str] =
    &["''", "\"\"", "0", "{}", "[]", "null", "false", "undefined"];

fn is_single_line_comment(trimmed: &str) -> bool {
    SINGLE_LINE_COMMENT_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

fn consume_active_block_comment(trimmed: &str, in_block_comment: &mut bool) -> bool {
    let Some(pos) = trimmed.find("*/").or_else(|| trimmed.find("-/")) else {
        return true;
    };
    *in_block_comment = false;
    pos + 2 >= trimmed.len()
}

fn consume_opening_block_comment(trimmed: &str, in_block_comment: &mut bool) -> bool {
    let end_pattern = if trimmed.starts_with("/*") {
        "*/"
    } else if trimmed.starts_with("/-") {
        "-/"
    } else {
        return false;
    };
    let Some(pos) = trimmed.find(end_pattern) else {
        *in_block_comment = true;
        return true;
    };
    pos + 2 >= trimmed.len()
}

fn filter_scannable_line<'a>(line: &'a str, in_block_comment: &mut bool) -> Option<&'a str> {
    if line.len() > 1000 {
        return None;
    }
    let trimmed = line.trim();
    if is_single_line_comment(trimmed) {
        return None;
    }
    if *in_block_comment && consume_active_block_comment(trimmed, in_block_comment) {
        return None;
    }
    if consume_opening_block_comment(trimmed, in_block_comment) {
        return None;
    }
    Some(trimmed)
}

fn step_raw_rust_str(
    ch: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    state: &mut CcnStringState,
) {
    if ch == '"' {
        if chars.peek() == Some(&'#') {
            chars.next();
        }
        state.in_raw_rust_str = false;
    }
}

fn step_active_string(ch: char, state: &mut CcnStringState, code_only: &mut String) {
    if ch == '\\' {
        state.escaped = true;
    } else if ch == state.string_quote {
        state.in_string = false;
        code_only.push(ch);
    }
}

fn is_raw_rust_str_prefix(ch: char, next: Option<&char>) -> bool {
    ch == 'r' && matches!(next, Some('"' | '#'))
}

fn step_unquoted_char(
    ch: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    state: &mut CcnStringState,
    code_only: &mut String,
) {
    if is_raw_rust_str_prefix(ch, chars.peek()) {
        state.in_raw_rust_str = true;
        if chars.peek() == Some(&'#') {
            chars.next();
        }
        chars.next();
    } else if matches!(ch, '"' | '\'' | '`') {
        state.in_string = true;
        state.string_quote = ch;
        code_only.push(ch);
    } else {
        code_only.push(ch);
    }
}

fn strip_string_literals(trimmed: &str, state: &mut CcnStringState) -> String {
    let mut code_only = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if state.in_raw_rust_str {
            step_raw_rust_str(ch, &mut chars, state);
        } else if state.escaped {
            state.escaped = false;
        } else if state.in_string {
            step_active_string(ch, state, &mut code_only);
        } else {
            step_unquoted_char(ch, &mut chars, state, &mut code_only);
        }
    }
    code_only
}

fn has_valid_keyword_boundary(code_only: &str, abs_pos: usize, token: &str) -> bool {
    if !token.ends_with(' ') || abs_pos == 0 {
        return true;
    }
    match code_only[..abs_pos].chars().next_back() {
        Some(prev_ch) => !prev_ch.is_alphanumeric() && prev_ch != '_',
        None => true,
    }
}

fn is_control_flow_case(code_only: &str, abs_pos: usize) -> bool {
    // In Swift and TypeScript, enum variant declarations (e.g. `case foo = "foo"`, `case foo`)
    // are declarative type definitions, not control-flow decision branches.
    // A true control-flow switch case statement terminates with a colon `:`.
    let line_suffix = &code_only[abs_pos..];
    line_suffix.contains(':') && !line_suffix.contains('=')
}

fn is_control_flow_or(code_only: &str, abs_pos: usize) -> bool {
    // Check if this || is a Rust zero-argument closure (e.g. || { ... }, move || ...)
    let before = code_only[..abs_pos].trim_end();
    if before.is_empty() || CLOSURE_OR_PREFIXES.iter().any(|p| before.ends_with(p)) {
        return false;
    }
    // Check if this || is a default value fallback rather than control branching
    let after = code_only[abs_pos + 2..].trim_start();
    !FALLBACK_OR_LITERALS
        .iter()
        .any(|lit| after.starts_with(lit))
}

fn is_counted_branch_token(code_only: &str, abs_pos: usize, token: &str) -> bool {
    if !has_valid_keyword_boundary(code_only, abs_pos, token) {
        return false;
    }
    match token {
        "case " => is_control_flow_case(code_only, abs_pos),
        "||" => is_control_flow_or(code_only, abs_pos),
        _ => true,
    }
}

fn count_token_occurrences(code_only: &str, token: &str) -> usize {
    let mut count = 0;
    // POT-002: Bounded by line length (start increases each iteration)
    let mut start = 0;
    while let Some(pos) = code_only[start..].find(token) {
        let abs_pos = start + pos;
        if is_counted_branch_token(code_only, abs_pos, token) {
            count += 1;
        }
        start = abs_pos + token.len();
    }
    count
}

pub fn compute_ccn(content: &str) -> usize {
    let mut complexity = 1;
    let mut in_block_comment = false;
    let mut str_state = CcnStringState::default();

    for line in content.lines() {
        let Some(trimmed) = filter_scannable_line(line, &mut in_block_comment) else {
            continue;
        };
        let code_only = strip_string_literals(trimmed, &mut str_state);
        for token in CCN_BRANCH_TOKENS {
            complexity += count_token_occurrences(&code_only, token);
        }
    }
    complexity
}

pub fn compute_maintainability_index(ccn: usize, loc: usize) -> f64 {
    if loc == 0 {
        return 100.0;
    }
    let v = ((loc as f64) * 8.0).max(1.0);
    let loc_f = (loc as f64).max(1.0);
    let ccn_f = ccn as f64;

    let raw_mi = 171.0 - 5.2 * v.ln() - 0.23 * ccn_f - 16.2 * loc_f.ln();
    // Oman-Hagemeister (1992) / SEI canonical maintainability index on [0, 100]
    raw_mi.clamp(0.0, 100.0)
}

const EXCLUDED_PATH_SUBSTRINGS: &[&str] = &[
    "fixtures",
    ".spec.",
    ".min.",
    ".bundle.",
    "/vendor/",
    "static/js/vendor",
    "smoldot-bundle",
    "nomt-wasm",
    "/.twenty/",
    "/output/",
    "/dist/",
    "/build/",
    "node_modules",
    "target/",
    "/.cargo/",
    "/.rustup/",
];

const EXCLUDED_PATH_SUFFIXES: &[&str] = &[
    "crates/ais-core/src/autoresearch_scanner.rs",
    "crates/ais-core/src/autoresearch_holdout.rs",
];

fn is_scannable_source_file(path: &Path) -> bool {
    let path_str = path.to_string_lossy();
    let excluded = crate::provenance::is_test_or_mock_path(path)
        || EXCLUDED_PATH_SUBSTRINGS
            .iter()
            .any(|s| path_str.contains(s))
        || EXCLUDED_PATH_SUFFIXES.iter().any(|s| path_str.ends_with(s));
    if excluded {
        return false;
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    matches!(
        ext,
        "rs" | "ts"
            | "tsx"
            | "js"
            | "mjs"
            | "jsx"
            | "py"
            | "swift"
            | "kt"
            | "kts"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "hxx"
            | "sol"
            | "lua"
            | "sh"
            | "sql"
            | "tf"
            | "hcl"
            | "lean"
    )
}

fn compile_fn_regex(pattern: &str) -> Option<regex::Regex> {
    regex::Regex::new(pattern).ok()
}

fn count_regex_matches(re: Option<&regex::Regex>, content: &str) -> usize {
    re.map_or(0, |r| r.find_iter(content).count())
}

static RUST_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?(?:async\s+)?(?:const\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]+"\s+)?fn\s+[a-zA-Z0-9_]+"#,
    )
});
static PY_DEF_RE: std::sync::LazyLock<Option<regex::Regex>> =
    std::sync::LazyLock::new(|| compile_fn_regex(r#"(?m)^\s*(?:async\s+)?def\s+[a-zA-Z0-9_]+"#));
static SWIFT_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|internal|fileprivate|open|nonisolated)\s+)?(?:(?:static|class|mutating|override|final)\s+)?(?:func\s+[a-zA-Z0-9_]+|init\s*(?:<[^>]+>)?\s*\()"#,
    )
});
static KT_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:(?:public|private|internal|protected|override)\s+)?(?:suspend\s+)?fun\s+[a-zA-Z0-9_]+"#,
    )
});
static SOL_FN_RE: std::sync::LazyLock<Option<regex::Regex>> =
    std::sync::LazyLock::new(|| compile_fn_regex(r#"(?m)^\s*function\s+[a-zA-Z0-9_]+"#));
static LUA_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(r#"(?m)^\s*(?:local\s+)?function\s+[a-zA-Z0-9_]+"#)
});
static SH_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(r#"(?m)^\s*(?:function\s+)?[a-zA-Z0-9_-]+\s*\(\)\s*\{"#)
});
static SQL_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?im)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TRIGGER|VIEW|TABLE|PROCEDURE|FUNCTION)\s+[a-zA-Z0-9_]+"#,
    )
});
static TF_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(r#"(?m)^\s*(?:resource|module|data)\s+"[^"]+"\s+"[^"]+""#)
});
static LEAN_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:def|theorem|lemma|instance|structure|inductive)\s+[a-zA-Z0-9_'.]+"#,
    )
});
static TS_FN_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function(?:\s+[a-zA-Z0-9_]+)?\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+[a-zA-Z0-9_]+(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s*)?(?:<[^>]+>)?\s*(?:\([^)]*\)|[a-zA-Z0-9_]+)\s*=>"#,
    )
});
static TS_METHOD_RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
    compile_fn_regex(
        r#"(?m)^\s*(?:(?:public|private|protected|static|async|override)\s+)*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^)]*\)\s*(?::\s*[^\{]+)?\s*\{"#,
    )
});

fn count_ts_like_functions(content: &str) -> usize {
    let method_cnt = TS_METHOD_RE.as_ref().map_or(0, |re| {
        re.captures_iter(content)
            .filter(|cap| {
                let name = cap.get(1).map_or("", |m| m.as_str());
                !matches!(
                    name,
                    "if" | "else"
                        | "for"
                        | "while"
                        | "switch"
                        | "catch"
                        | "with"
                        | "return"
                        | "typeof"
                        | "delete"
                )
            })
            .count()
    });
    count_regex_matches(TS_FN_RE.as_ref(), content) + method_cnt
}

fn count_functions(content: &str, ext: &str) -> usize {
    match ext {
        "rs" => count_regex_matches(RUST_FN_RE.as_ref(), content),
        "py" => count_regex_matches(PY_DEF_RE.as_ref(), content),
        "swift" => count_regex_matches(SWIFT_FN_RE.as_ref(), content),
        "kt" | "kts" => count_regex_matches(KT_FN_RE.as_ref(), content),
        "sol" => count_regex_matches(SOL_FN_RE.as_ref(), content),
        "lua" => count_regex_matches(LUA_FN_RE.as_ref(), content),
        "sh" => count_regex_matches(SH_FN_RE.as_ref(), content),
        "sql" => count_regex_matches(SQL_FN_RE.as_ref(), content),
        "tf" | "hcl" => count_regex_matches(TF_FN_RE.as_ref(), content),
        "lean" => count_regex_matches(LEAN_FN_RE.as_ref(), content),
        _ => count_ts_like_functions(content),
    }
}

const RUST_FN_PREFIXES: &[&str] = &[
    "fn ",
    "pub fn ",
    "pub async fn ",
    "pub const fn ",
    "pub(crate) fn ",
    "pub(crate) async fn ",
    "pub(super) fn ",
    "pub(super) async fn ",
    "async fn ",
    "unsafe fn ",
    "const fn ",
];

const JS_IIFE_PREFIXES: &[&str] = &["(function", "(() =>", "(async function"];
const JS_IIFE_INFIXES: &[&str] = &["= (function", "= (() =>", "= (async function"];

fn is_rust_fn_header(trimmed: &str) -> bool {
    !trimmed.ends_with(';') && RUST_FN_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn is_js_iife_expr(trimmed: &str) -> bool {
    JS_IIFE_PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || JS_IIFE_INFIXES.iter().any(|p| trimmed.contains(p))
}

fn is_js_method_shorthand(trimmed: &str) -> bool {
    if !trimmed.ends_with('{') || !trimmed.contains('(') || !trimmed.contains(')') {
        return false;
    }
    let head = trimmed.split([' ', '(']).next().unwrap_or("");
    !matches!(
        head,
        "" | "if"
            | "else"
            | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "throw"
            | "typeof"
            | "delete"
            | "await"
            | "try"
            | "finally"
            | "do"
            | "//"
    )
}

fn is_js_ts_fn_start(trimmed: &str) -> bool {
    if is_js_iife_expr(trimmed) {
        return false;
    }
    let is_named_or_arrow =
        (trimmed.contains("function ") || trimmed.contains("=> {")) && trimmed.contains('{');
    is_named_or_arrow || is_js_method_shorthand(trimmed)
}

fn is_brace_fn_start(trimmed: &str, ext: &str) -> bool {
    match ext {
        "rs" => is_rust_fn_header(trimmed),
        "kt" | "kts" => trimmed.contains("fun ") && trimmed.contains('{'),
        "swift" => {
            (trimmed.starts_with("func ") || trimmed.contains(" func ")) && trimmed.contains('{')
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" => is_js_ts_fn_start(trimmed),
        _ => false,
    }
}

fn advance_quoted_byte(b: u8, quote: u8, in_quote: &mut Option<u8>, escaped: &mut bool) {
    if *escaped {
        *escaped = false;
    } else if b == b'\\' {
        *escaped = true;
    } else if b == quote {
        *in_quote = None;
    }
}

fn update_brace_depth_quote_aware(line: &str, depth: &mut i32, seen_brace: &mut bool) {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            advance_quoted_byte(b, q, &mut in_quote, &mut escaped);
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        match b {
            b'"' | b'\'' | b'`' => in_quote = Some(b),
            b'{' => {
                *depth += 1;
                *seen_brace = true;
            }
            b'}' => *depth -= 1,
            _ => {}
        }
    }
}

struct FunctionStatsAcc<'a> {
    in_fn: bool,
    depth: i32,
    seen_brace: bool,
    cur_lines: Vec<&'a str>,
    max_ccn: usize,
    max_loc: usize,
    total_fn_loc: usize,
    fn_count: usize,
}

impl<'a> FunctionStatsAcc<'a> {
    fn new() -> Self {
        Self {
            in_fn: false,
            depth: 0,
            seen_brace: false,
            cur_lines: Vec::new(),
            max_ccn: 0,
            max_loc: 0,
            total_fn_loc: 0,
            fn_count: 0,
        }
    }

    fn start_fn(&mut self) {
        self.in_fn = true;
        self.depth = 0;
        self.seen_brace = false;
        self.cur_lines.clear();
    }

    fn finish_current_fn(&mut self) {
        let body = self.cur_lines.join("\n");
        let ccn = compute_ccn(&body);
        let loc = self
            .cur_lines
            .iter()
            .filter(|l| !l.trim().is_empty())
            .count();
        self.max_ccn = self.max_ccn.max(ccn);
        self.max_loc = self.max_loc.max(loc);
        self.total_fn_loc += loc;
        self.fn_count += 1;
        self.in_fn = false;
        self.cur_lines.clear();
    }

    fn check_fn_end(&mut self, trimmed: &str) {
        if !self.seen_brace && trimmed.ends_with(';') {
            self.in_fn = false;
            self.cur_lines.clear();
        } else if self.seen_brace && self.depth <= 0 {
            self.finish_current_fn();
        }
    }

    fn step_line(&mut self, line: &'a str, ext: &str) {
        let trimmed = line.trim();
        if !self.in_fn && is_brace_fn_start(trimmed, ext) {
            self.start_fn();
        }
        if !self.in_fn {
            return;
        }
        self.cur_lines.push(line);
        update_brace_depth_quote_aware(trimmed, &mut self.depth, &mut self.seen_brace);
        self.check_fn_end(trimmed);
    }

    fn into_summary(self) -> Option<(usize, usize, usize, usize)> {
        if self.fn_count > 0 {
            Some((self.max_ccn, self.max_loc, self.total_fn_loc, self.fn_count))
        } else {
            None
        }
    }
}

fn compute_function_stats(content: &str, ext: &str) -> Option<(usize, usize, usize, usize)> {
    if !matches!(
        ext,
        "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "kt" | "kts" | "swift"
    ) {
        return None;
    }
    let mut acc = FunctionStatsAcc::new();
    for line in content.lines() {
        acc.step_line(line, ext);
    }
    acc.into_summary()
}

pub fn compute_max_function_metrics(content: &str, ext: &str) -> Option<(usize, usize)> {
    compute_function_stats(content, ext).map(|(max_ccn, max_loc, _, _)| (max_ccn, max_loc))
}

fn summarize_eval_content(eval_content: &str, ext: &str) -> Option<(usize, f64, usize)> {
    let loc = eval_content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    if loc == 0 {
        return None;
    }
    let ccn = compute_ccn(eval_content);
    let raw_routines = count_functions(eval_content, ext);
    let effective_routines = if raw_routines > 0 {
        raw_routines.max(1)
    } else {
        loc.div_ceil(25).max(1)
    };
    let fn_stats = compute_function_stats(eval_content, ext);
    let avg_loc = if let Some((_, _, total_fn_loc, fn_count)) = fn_stats {
        (total_fn_loc / fn_count).max(1)
    } else if ccn <= 2 {
        loc.clamp(1, 25)
    } else {
        (loc / effective_routines).max(1)
    };
    let avg_ccn = (ccn / effective_routines).max(1);
    let fn_ccn = fn_stats
        .map(|(m_ccn, _, _, _)| m_ccn.max(avg_ccn))
        .unwrap_or(avg_ccn);
    let mi = compute_maintainability_index(fn_ccn, avg_loc);
    Some((fn_ccn, mi, loc))
}

pub fn analyze_file_metrics(path: &Path) -> Option<(usize, f64, usize)> {
    if !is_scannable_source_file(path) {
        return None;
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let content = fs::read_to_string(path).ok()?;
    let eval_content = if ext == "rs" {
        crate::ast::strip_cfg_test_blocks(&content)
    } else {
        content
    };
    summarize_eval_content(&eval_content, ext)
}

fn is_ignored_dir(e: &walkdir::DirEntry) -> bool {
    let name = e.file_name().to_string_lossy();
    crate::structure::is_ignored_directory_name(name.as_ref())
        || matches!(
            name.as_ref(),
            ".vscode" | ".idea" | ".cargo" | ".rustup" | ".turso"
        )
}

struct FileMetricRow {
    rel_path: std::path::PathBuf,
    rel_str: String,
    hash: u64,
    size_bytes: u64,
    mtime_ns: u128,
    ccn: usize,
    mi: f64,
    loc: usize,
    dirty_entry: bool,
}

fn collect_scannable_metric_files(
    root: &Path,
    manifest_excludes: Option<&regex::RegexSet>,
) -> Vec<std::path::PathBuf> {
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            !is_ignored_dir(e)
                && !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes)
        })
        .filter_map(|e| e.ok())
        .filter(|entry| {
            let p_str = entry.path().to_string_lossy();
            !p_str.contains("xtask/")
                && entry.file_type().is_file()
                && is_scannable_source_file(entry.path())
                && !crate::pallets::is_manifest_excluded(root, entry.path(), manifest_excludes)
        })
        .map(|entry| entry.path().to_path_buf())
        .collect()
}

fn row_from_cached(
    rel_path: std::path::PathBuf,
    rel_str: String,
    cached: &crate::cache::CachedFileMetrics,
    hash: u64,
    size_bytes: u64,
    mtime_ns: u128,
    dirty_entry: bool,
) -> FileMetricRow {
    FileMetricRow {
        rel_path,
        rel_str,
        hash,
        size_bytes,
        mtime_ns,
        ccn: cached.ccn,
        mi: cached.mi,
        loc: cached.loc,
        dirty_entry,
    }
}

fn try_stat_fresh_cached_row(
    rel_path: &Path,
    rel_str: &str,
    cached: &crate::cache::CachedFileMetrics,
    size_bytes: u64,
    mtime_ns: u128,
    cache_saved_ns: u128,
) -> Option<FileMetricRow> {
    if !crate::cache::is_stat_fresh(
        cached.size_bytes,
        cached.mtime_ns,
        size_bytes,
        mtime_ns,
        cache_saved_ns,
    ) {
        return None;
    }
    Some(row_from_cached(
        rel_path.to_path_buf(),
        rel_str.to_string(),
        cached,
        cached.hash,
        size_bytes,
        mtime_ns,
        false,
    ))
}

fn load_eval_content(path: &Path, ext: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let eval_content = if ext == "rs" {
        crate::ast::strip_cfg_test_blocks(&content)
    } else {
        content
    };
    if !eval_content.lines().any(|l| !l.trim().is_empty()) {
        return None;
    }
    Some(eval_content)
}

fn evaluate_file_metric_row(
    root: &Path,
    path: std::path::PathBuf,
    cache: &crate::cache::AisLayerCache,
) -> Option<FileMetricRow> {
    let rel_path = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
    let rel_str = rel_path.to_string_lossy().to_string();
    let (size_bytes, mtime_ns) = crate::cache::stat_file_sig(&path)?;
    let cached = cache.metrics.get(&rel_str);
    if let Some(entry) = cached {
        if let Some(row) = try_stat_fresh_cached_row(
            &rel_path,
            &rel_str,
            entry,
            size_bytes,
            mtime_ns,
            cache.cache_saved_ns,
        ) {
            return Some(row);
        }
    }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let eval_content = load_eval_content(&path, ext)?;
    let hash = crate::cache::compute_content_hash(&eval_content);
    if let Some(entry) = cached.filter(|c| c.hash == hash) {
        return Some(row_from_cached(
            rel_path, rel_str, entry, hash, size_bytes, mtime_ns, true,
        ));
    }
    let (ccn, mi, loc) = summarize_eval_content(&eval_content, ext)?;
    Some(FileMetricRow {
        rel_path,
        rel_str,
        hash,
        size_bytes,
        mtime_ns,
        ccn,
        mi,
        loc,
        dirty_entry: true,
    })
}

struct MetricsAggregator {
    max_ccn: usize,
    total_ccn: usize,
    min_mi: f64,
    total_mi: f64,
    total_loc: usize,
    files_scanned: usize,
    files_above_ccn_goal: Vec<FileMetricSummary>,
    files_below_mi_goal: Vec<FileMetricSummary>,
    updated: bool,
}

impl MetricsAggregator {
    fn new() -> Self {
        Self {
            max_ccn: 0,
            total_ccn: 0,
            min_mi: 100.0,
            total_mi: 0.0,
            total_loc: 0,
            files_scanned: 0,
            files_above_ccn_goal: Vec::new(),
            files_below_mi_goal: Vec::new(),
            updated: false,
        }
    }

    fn ingest(&mut self, row: FileMetricRow, cache: &mut crate::cache::AisLayerCache) {
        self.max_ccn = self.max_ccn.max(row.ccn);
        self.min_mi = self.min_mi.min(row.mi);
        let rounded_mi = (row.mi * 10.0).round() / 10.0;
        if row.ccn > 10 {
            self.files_above_ccn_goal.push(FileMetricSummary {
                path: row.rel_path.clone(),
                ccn: row.ccn,
                mi: rounded_mi,
                loc: row.loc,
            });
        }
        if row.mi < 80.0 {
            self.files_below_mi_goal.push(FileMetricSummary {
                path: row.rel_path,
                ccn: row.ccn,
                mi: rounded_mi,
                loc: row.loc,
            });
        }
        self.total_ccn += row.ccn;
        self.total_mi += row.mi;
        self.total_loc += row.loc;
        self.files_scanned += 1;
        if row.dirty_entry {
            cache.metrics.insert(
                row.rel_str,
                crate::cache::CachedFileMetrics {
                    hash: row.hash,
                    size_bytes: row.size_bytes,
                    mtime_ns: row.mtime_ns,
                    ccn: row.ccn,
                    mi: row.mi,
                    loc: row.loc,
                    top_line: 0,
                    top_sym: None,
                    top_hint: None,
                },
            );
            self.updated = true;
        }
    }

    fn build_report(mut self) -> QualityMetricsReport {
        self.files_above_ccn_goal
            .sort_by(|a, b| b.ccn.cmp(&a.ccn).then_with(|| a.path.cmp(&b.path)));
        self.files_below_mi_goal.sort_by(|a, b| {
            a.mi.partial_cmp(&b.mi)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.path.cmp(&b.path))
        });
        let avg_ccn = if self.files_scanned > 0 {
            self.total_ccn as f64 / self.files_scanned as f64
        } else {
            1.0
        };
        let avg_mi = if self.files_scanned > 0 {
            self.total_mi / self.files_scanned as f64
        } else {
            100.0
        };
        QualityMetricsReport {
            max_ccn: self.max_ccn,
            avg_ccn: (avg_ccn * 10.0).round() / 10.0,
            min_mi: (self.min_mi * 10.0).round() / 10.0,
            avg_mi: (avg_mi * 10.0).round() / 10.0,
            total_loc: self.total_loc,
            files_scanned: self.files_scanned,
            files_above_ccn_goal: self.files_above_ccn_goal,
            files_below_mi_goal: self.files_below_mi_goal,
        }
    }
}

pub fn scan_codebase_metrics(root: &Path) -> QualityMetricsReport {
    use rayon::prelude::*;

    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let files_to_scan = collect_scannable_metric_files(root, manifest_excludes.as_ref());
    let rows: Vec<FileMetricRow> = files_to_scan
        .into_par_iter()
        .filter_map(|path| evaluate_file_metric_row(root, path, &cache))
        .collect();
    let mut agg = MetricsAggregator::new();
    for row in rows {
        agg.ingest(row, &mut cache);
    }
    if agg.updated {
        crate::cache::save_layer_cache(root, &cache);
    }
    agg.build_report()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_ccn_simple() {
        let code = "fn foo() { if a && b { return; } }";
        let ccn = compute_ccn(code);
        assert!(ccn >= 2);
    }

    #[test]
    fn test_compute_maintainability_index() {
        let mi = compute_maintainability_index(5, 50);
        assert!(mi > 30.0);
        assert!(mi <= 100.0);
    }

    #[test]
    fn test_compute_maintainability_index_zero_loc() {
        let mi = compute_maintainability_index(1, 0);
        assert_eq!(mi, 100.0);
    }

    #[test]
    fn test_monolith_function_ccn_not_diluted() {
        let mut src =
            String::from("fn tiny() {}\nfn monolith(x: i32) -> i32 {\n    let mut acc = 0;\n");
        for i in 0..25 {
            src.push_str(&format!("    if x == {i} {{ acc += {i}; }}\n"));
        }
        src.push_str("    acc\n}\n");
        let (max_ccn, _max_loc) = compute_max_function_metrics(&src, "rs").unwrap();
        assert!(max_ccn >= 26, "expected monolith CCN >= 26, got {max_ccn}");
    }

    #[test]
    fn test_count_functions_ignores_control_flow_and_data_decls() {
        let js = "const CFG = {\n  a: 1,\n};\nasync function handle(x) {\n  if (x) {\n    for (let i = 0; i < 3; i++) {\n      if (i > 1) { return i; }\n    }\n  }\n}\n";
        assert_eq!(count_functions(js, "js"), 1);

        let rs = "pub struct S { a: i32 }\npub const C: i32 = 1;\nimpl S {\n  pub fn f(&self) -> i32 { self.a }\n}\n";
        assert_eq!(count_functions(rs, "rs"), 1);
    }

    #[test]
    fn test_compute_ccn_exempts_string_fallback_literals() {
        let js = "function norm(r) {\n  return [r.provider || 'unknown', r.currency || \"\", r.note || 'if while &&'];\n}\n";
        assert_eq!(compute_ccn(js), 1);
    }

    #[test]
    fn test_compute_ccn_comments_and_raw_strings() {
        let code = "\
/* multi-line
if while &&
*/
/- lean block
match for ||
-/
// if a && b
let s = r#\"if match while && ||\"#;
let t = r\"for catch elif\";
if a { return 1; }
";
        assert_eq!(compute_ccn(code), 2);
    }

    #[test]
    fn test_compute_ccn_escaped_quotes_and_keyword_boundaries() {
        let code = "\
let msg = \"escaped \\\" if while && \\\" still string\";
let notify_if_ready = true;
let my_match = 1;
let before_for = 2;
if ok { return 1; }
";
        assert_eq!(compute_ccn(code), 2);
    }

    #[test]
    fn test_compute_ccn_case_and_closures_and_fallbacks() {
        let swift = "\
enum Kind {
    case alpha = \"a\"
    case beta
}
switch k {
case .alpha:
    break
}
";
        assert_eq!(compute_ccn(swift), 2);

        let rust_and_js = "\
let f = || { 1 };
let g = move || { 2 };
let a = x || '';
let b = y || \"\";
let c = z || 0;
let d = w || {};
let e = v || [];
let n = u || null;
let fl = t || false;
let un = s || undefined;
let real = p || q;
";
        assert_eq!(compute_ccn(rust_and_js), 2);
    }

    #[test]
    fn test_metrics_rs_self_ccn_and_mi_thresholds() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/metrics.rs");
        let (ccn, mi, loc) = analyze_file_metrics(&path).expect("metrics.rs should be analyzable");
        assert!(loc > 0);
        assert!(ccn <= 10, "expected metrics.rs CCN <= 10, got {ccn}");
        assert!(mi >= 80.0, "expected metrics.rs MI >= 80.0, got {mi}");
    }
}
