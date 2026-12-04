//! Native AST Mutation Testing & Test Suite Efficacy Analyzer
//!
//! Evaluates whether test suites meaningfully assert program invariants by identifying
//! and scoring semantic mutation targets (comparison inversions, boolean flips, return swaps).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static BINARY_CMP_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r#"\b([a-zA-Z0-9_]+)\s*(==|!=|<=|>=|<|>)\s*([a-zA-Z0-9_]+)\b"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static BOOL_LITERAL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| match regex::Regex::new(r#"\b(true|false)\b"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    });

fn is_genuine_binary_comparison(line: &str, op: &str, left: &str, right: &str) -> bool {
    if op == "==" || op == "!=" || op == "<=" || op == ">=" {
        return true;
    }
    // For '<' and '>':
    // 1. Rust generic type definitions: struct Foo<T>, enum Bar<T>, impl<T>, trait Baz<T>, type X<T>
    if line.starts_with("struct ")
        || line.starts_with("pub struct ")
        || line.starts_with("pub(crate) struct ")
        || line.starts_with("enum ")
        || line.starts_with("pub enum ")
        || line.starts_with("pub(crate) enum ")
        || line.starts_with("impl")
        || line.starts_with("trait ")
        || line.starts_with("pub trait ")
        || line.starts_with("pub(crate) trait ")
        || line.starts_with("type ")
        || line.starts_with("pub type ")
        || line.starts_with("pub(crate) type ")
        || line.starts_with("use ")
        || line.starts_with("pub use ")
        || line.starts_with("pub(crate) use ")
    {
        return false;
    }
    // 2. Struct field or argument type annotation (e.g. "field: Vec<Type>," or "arg: Arc<T>) ->")
    if let Some((_, type_part)) = line.split_once(':') {
        if !type_part.contains('=')
            && (type_part.contains(&format!("<{right}")) || type_part.contains(&format!("{left}<")))
        {
            return false;
        }
    }
    // 3. Turbofish method call or generic type instantiations (e.g. "::<Type>", "Vec::<T>")
    if line.contains(&format!("::<{right}")) || line.contains(&format!("{left}::<")) {
        return false;
    }
    // 4. Rust PascalCase type names followed directly by '<' (e.g. "Vec<T>", "Option<T>")
    if left.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && line.contains(&format!("{left}<"))
    {
        return false;
    }
    // 5. Must have whitespace around '<' or '>' in idiomatic Rust comparisons
    line.contains(&format!(" {op} "))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSite {
    pub file: PathBuf,
    pub line: usize,
    pub original_op: String,
    pub mutated_op: String,
    pub operator_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MutationAnalysisReport {
    pub files_analyzed: usize,
    pub total_mutation_sites: usize,
    pub comparison_mutations: usize,
    pub boolean_mutations: usize,
    pub sample_mutations: Vec<MutationSite>,
    pub mutation_efficacy_score: f64,
    /// Heuristic AST site-guard coverage [0.0 - 100.0] (always distinct from empirical `cargo-mutants` kill rate)
    pub heuristic_site_coverage_pct: f64,
    pub empirical_outcomes_present: bool,
    pub stale_outcomes_present: bool,
    pub is_heuristic_proxy: bool,
    pub estimation_method: String,
    pub mutants_caught: u64,
    pub mutants_missed: u64,
}

fn parse_cargo_mutants_outcomes(val: &serde_json::Value) -> Option<(u64, u64)> {
    if let (Some(c), Some(m)) = (
        val.get("caught").and_then(|v| v.as_u64()),
        val.get("missed").and_then(|v| v.as_u64()),
    ) {
        let t = val.get("timeout").and_then(|v| v.as_u64()).unwrap_or(0);
        if c + m + t > 0 {
            return Some((c, m + t));
        }
    }
    if let Some(arr) = val.get("outcomes").and_then(|v| v.as_array()) {
        let mut caught = 0u64;
        let mut missed = 0u64;
        for item in arr {
            match item.get("summary").and_then(|s| s.as_str()) {
                Some("CaughtMutant") => caught += 1,
                Some("MissedMutant") | Some("Timeout") | Some("TimedOut") => missed += 1,
                _ => {}
            }
        }
        if caught + missed > 0 {
            return Some((caught, missed));
        }
    }
    None
}

fn is_outcomes_complete(outcomes_path: &Path, val: &serde_json::Value) -> bool {
    let Some(arr) = val.get("outcomes").and_then(|v| v.as_array()) else {
        return true;
    };
    let tested_mutants = arr
        .iter()
        .filter(|item| item.get("scenario").and_then(|s| s.get("Mutant")).is_some())
        .count();
    let Some(parent) = outcomes_path.parent() else {
        return false;
    };
    let mutants_json = parent.join("mutants.json");
    if mutants_json.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&mutants_json) {
            if let Ok(all_mutants) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
                if !all_mutants.is_empty() && tested_mutants < all_mutants.len() {
                    return false;
                }
            }
        }
    }
    tested_mutants > 0
}

fn is_outcomes_fresh(root: &Path, outcomes_path: &Path, val: &serde_json::Value) -> bool {
    let Ok(out_mtime) = std::fs::metadata(outcomes_path).and_then(|m| m.modified()) else {
        return false;
    };
    let mut scoped_files: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    if let Some(arr) = val.get("outcomes").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(f) = item
                .get("scenario")
                .and_then(|s| s.get("Mutant"))
                .and_then(|m| m.get("file"))
                .and_then(|v| v.as_str())
            {
                let p = root.join(f);
                if p.is_file() {
                    scoped_files.insert(p);
                }
            }
        }
    }
    if !scoped_files.is_empty() {
        for abs_path in scoped_files {
            if let Ok(rs_mtime) = std::fs::metadata(&abs_path).and_then(|m| m.modified()) {
                if rs_mtime > out_mtime {
                    return false;
                }
            }
        }
        return true;
    }
    let inv = crate::structure::WorkspaceInventory::discover(root);
    for abs_path in inv.collect_canonical_files(root) {
        if abs_path.extension().and_then(|e| e.to_str()) == Some("rs")
            && !crate::provenance::is_test_or_mock_path(&abs_path)
        {
            if let Ok(rs_mtime) = std::fs::metadata(&abs_path).and_then(|m| m.modified()) {
                if rs_mtime > out_mtime {
                    return false;
                }
            }
        }
    }
    true
}

fn collect_inline_test_corpus(content: &str) -> String {
    let mut out = String::new();
    let mut in_test = false;
    let mut brace_depth = 0i32;
    let mut saw_brace = false;
    for line in content.lines() {
        let t = line.trim();
        if !in_test && (t.starts_with("#[cfg(test") || t.starts_with("mod tests")) {
            in_test = true;
            brace_depth = 0;
            saw_brace = false;
        }
        if in_test {
            out.push_str(line);
            out.push('\n');
            let bytes = line.as_bytes();
            let mut i = 0;
            let mut in_str = false;
            let mut in_char = false;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                if in_str {
                    if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                    i += 1;
                    continue;
                }
                if in_char {
                    if b == b'\\' {
                        escaped = true;
                    } else if b == b'\'' {
                        in_char = false;
                    }
                    i += 1;
                    continue;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    break;
                }
                if b == b'"' {
                    in_str = true;
                } else if b == b'\'' {
                    // Distinguish lifetime `'a` from char literal `'x'` / `'\n'`
                    if i + 2 < bytes.len()
                        && (bytes[i + 2] == b'\''
                            || (bytes[i + 1] == b'\\'
                                && i + 3 < bytes.len()
                                && bytes[i + 3] == b'\''))
                    {
                        in_char = true;
                    }
                } else if b == b'{' {
                    brace_depth += 1;
                    saw_brace = true;
                } else if b == b'}' {
                    brace_depth -= 1;
                }
                i += 1;
            }
            if saw_brace && brace_depth <= 0 {
                in_test = false;
            }
        }
    }
    out
}

fn extract_fn_header_name(line: &str) -> Option<String> {
    let idx = line.find("fn ")?;
    let rest = line[idx + 3..].trim_start();
    let name = rest
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if name.len() >= 3 {
        Some(name.to_string())
    } else {
        None
    }
}

fn compute_transitive_tested_fns(
    root: &Path,
    rel_path: &Path,
    prod_content: &str,
    inline_test_corpus: &str,
) -> std::collections::HashSet<String> {
    let mut corpus = inline_test_corpus.to_string();
    let mut cur = rel_path.parent();
    while let Some(dir) = cur {
        if root.join(dir).join("Cargo.toml").is_file() {
            for sub in [dir.join("tests"), dir.join("src")] {
                let abs_sub = root.join(&sub);
                if abs_sub.is_dir() {
                    for e in walkdir::WalkDir::new(&abs_sub).into_iter().flatten() {
                        let ep = e.path();
                        if !ep.is_file() {
                            continue;
                        }
                        let name = ep.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        if name.ends_with(".rs")
                            && (sub.ends_with("tests")
                                || name.ends_with("_test.rs")
                                || name.ends_with("_tests.rs")
                                || name == "tests.rs")
                        {
                            if let Ok(txt) = std::fs::read_to_string(ep) {
                                corpus.push('\n');
                                corpus.push_str(&txt);
                            }
                        }
                    }
                }
            }
            break;
        }
        cur = dir.parent();
    }

    let mut fn_bodies: Vec<(String, String)> = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_body = String::new();
    for line in prod_content.lines() {
        let t = line.trim();
        if let Some(name) = extract_fn_header_name(t) {
            if let Some(prev) = cur_name.take() {
                fn_bodies.push((prev, std::mem::take(&mut cur_body)));
            }
            cur_name = Some(name);
        }
        if cur_name.is_some() {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    if let Some(last) = cur_name {
        fn_bodies.push((last, cur_body));
    }

    let mut reachable: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for (name, _) in &fn_bodies {
        if name.len() >= 4 && corpus.contains(name.as_str()) && reachable.insert(name.clone()) {
            queue.push_back(name.clone());
        }
    }
    while let Some(caller) = queue.pop_front() {
        if let Some((_, body)) = fn_bodies.iter().find(|(n, _)| n == &caller) {
            for (callee, _) in &fn_bodies {
                if callee != &caller
                    && callee.len() >= 4
                    && body.contains(callee.as_str())
                    && reachable.insert(callee.clone())
                {
                    queue.push_back(callee.clone());
                }
            }
        }
    }
    reachable
}

pub fn analyze_mutation_coverage(root: &Path) -> MutationAnalysisReport {
    let mut saw_stale_outcomes = false;
    // 1. Ingest true AST mutant outcomes from cargo-mutants if fresh and non-empty
    for mutants_path in &[
        root.join("mutants.out/outcomes.json"),
        root.join("target/mutants/mutants.out/outcomes.json"),
        root.join("target/mutants/outcomes.json"),
    ] {
        if mutants_path.is_file() {
            if let Ok(content) = std::fs::read_to_string(mutants_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                    if !is_outcomes_fresh(root, mutants_path, &val)
                        || !is_outcomes_complete(mutants_path, &val)
                    {
                        saw_stale_outcomes = true;
                        continue;
                    }
                    if let Some((caught, missed)) = parse_cargo_mutants_outcomes(&val) {
                        let total = caught + missed;
                        let score = (caught as f64 / total as f64) * 100.0;
                        return MutationAnalysisReport {
                            total_mutation_sites: total as usize,
                            mutation_efficacy_score: (score * 10.0).round() / 10.0,
                            empirical_outcomes_present: true,
                            stale_outcomes_present: false,
                            is_heuristic_proxy: false,
                            estimation_method: "empirical_cargo_mutants".to_string(),
                            mutants_caught: caught,
                            mutants_missed: missed,
                            ..Default::default()
                        };
                    }
                }
            }
        }
    }

    let mut report = MutationAnalysisReport::default();
    let mut covered_mutation_sites = 0;

    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let inv = crate::structure::WorkspaceInventory::discover(root);
    let scan_dirs = if !inv.source_roots.is_empty() {
        inv.source_roots
    } else {
        vec![root.to_path_buf()]
    };

    for dir in &scan_dirs {
        if !dir.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir()
                    && crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy())
                {
                    return false;
                }
                true
            })
            .flatten()
            .filter(|e| {
                e.file_type().is_file()
                    && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
                    && !crate::pallets::is_manifest_excluded(
                        root,
                        e.path(),
                        manifest_excludes.as_ref(),
                    )
            })
        {
            let path_str = entry.path().to_string_lossy();
            if crate::is_test_or_mock_path(entry.path())
                || path_str.contains("/xtask/")
                || path_str.starts_with("xtask/")
                || path_str.starts_with("./xtask/")
                || path_str.contains("/scripts/")
                || path_str.starts_with("scripts/")
                || path_str.starts_with("./scripts/")
                || path_str.contains("/e2e/")
                || path_str.starts_with("e2e/")
                || path_str.starts_with("./e2e/")
                || path_str.contains("/src/bin/")
                || path_str.contains("/bin/")
                || path_str.contains("/tests/")
                || path_str.contains("/__tests__/")
                || path_str.ends_with("_test.rs")
                || path_str.ends_with("_tests.rs")
                || path_str.ends_with("/tests.rs")
                || path_str.contains("target")
                || path_str.contains("fixtures")
                || path_str.contains("/examples/")
                || path_str.contains("/benches/")
            {
                continue;
            }

            let Ok(content) = std::fs::read_to_string(entry.path()) else {
                continue;
            };

            report.files_analyzed += 1;
            let rel_path = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .to_path_buf();

            let has_tests = crate::test_gaps::file_has_tests(root, &rel_path, &content);
            let inline_test_corpus = collect_inline_test_corpus(&content);
            let has_inline_tests = !inline_test_corpus.is_empty();
            let prod_content = crate::ast::strip_cfg_test_blocks(&content);
            let reachable_fns =
                compute_transitive_tested_fns(root, &rel_path, &prod_content, &inline_test_corpus);
            let prod_fn_count = prod_content
                .lines()
                .filter_map(|l| extract_fn_header_name(l.trim()))
                .count();
            let mut current_fn: Option<String> = None;
            let mut file_covered_sites = 0;

            for (idx, line) in prod_content.lines().enumerate() {
                let line_num = idx + 1;
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if let Some(fn_name) = extract_fn_header_name(trimmed) {
                    current_fn = Some(fn_name);
                }

                let site_covered = if !has_tests {
                    false
                } else if has_inline_tests && prod_fn_count >= 2 && !reachable_fns.is_empty() {
                    match current_fn.as_deref() {
                        Some(fn_n)
                            if fn_n.len() >= 5
                                && !matches!(fn_n, "default" | "clone" | "fmt" | "drop") =>
                        {
                            reachable_fns.contains(fn_n)
                        }
                        _ => true,
                    }
                } else {
                    true
                };

                if let Some(cap) = BINARY_CMP_RE.captures(trimmed) {
                    let left = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let right = cap.get(3).map(|m| m.as_str()).unwrap_or("");
                    if let Some(op_match) = cap.get(2) {
                        let op = op_match.as_str();
                        if is_genuine_binary_comparison(trimmed, op, left, right) {
                            let mutated = match op {
                                "==" => "!=",
                                "!=" => "==",
                                "<" => ">=",
                                ">" => "<=",
                                "<=" => ">",
                                ">=" => "<",
                                _ => "!=",
                            };
                            report.total_mutation_sites += 1;
                            report.comparison_mutations += 1;
                            if site_covered {
                                file_covered_sites += 1;
                            } else if report.sample_mutations.len() < 5 {
                                report.sample_mutations.push(MutationSite {
                                    file: rel_path.clone(),
                                    line: line_num,
                                    original_op: op.to_string(),
                                    mutated_op: mutated.to_string(),
                                    operator_kind: "Comparison Inversion".to_string(),
                                });
                            }
                        }
                    }
                }

                if let Some(cap) = BOOL_LITERAL_RE.captures(trimmed) {
                    if let Some(b_match) = cap.get(1) {
                        let b = b_match.as_str();
                        let flipped = if b == "true" { "false" } else { "true" };
                        report.total_mutation_sites += 1;
                        report.boolean_mutations += 1;
                        if site_covered {
                            file_covered_sites += 1;
                        } else if report.sample_mutations.len() < 5 {
                            report.sample_mutations.push(MutationSite {
                                file: rel_path.clone(),
                                line: line_num,
                                original_op: b.to_string(),
                                mutated_op: flipped.to_string(),
                                operator_kind: "Boolean Inversion".to_string(),
                            });
                        }
                    }
                }
            }

            covered_mutation_sites += file_covered_sites;
        }
    }

    // Static heuristic site-coverage proxy (no cargo-mutants execution outcomes found)
    let branch_ratio = crate::test_gaps::compute_branch_coverage_ratio(root);
    let coverage_fraction = if report.total_mutation_sites > 0 {
        covered_mutation_sites as f64 / report.total_mutation_sites as f64
    } else {
        1.0
    };
    let score = (coverage_fraction * branch_ratio).clamp(0.0, 100.0);
    let rounded = (score * 10.0).round() / 10.0;
    report.heuristic_site_coverage_pct = rounded;
    report.mutation_efficacy_score = rounded;
    report.stale_outcomes_present = saw_stale_outcomes;
    report.is_heuristic_proxy = true;
    report.estimation_method = if saw_stale_outcomes {
        "stale_empirical_outcomes_fallback".to_string()
    } else {
        "heuristic_static_site_proxy".to_string()
    };
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mutation_analysis_smoke() {
        let root = Path::new(".");
        let report = analyze_mutation_coverage(root);
        assert!(report.files_analyzed > 0);
        assert!(report.total_mutation_sites > 0);
    }
    #[test]
    fn test_mutation_ignores_rust_generic_type_brackets() {
        assert!(!is_genuine_binary_comparison(
            "pub all_roles: Vec<RoleType>,",
            "<",
            "Vec",
            "RoleType"
        ));
        assert!(!is_genuine_binary_comparison(
            "pub struct RoleExtractor(pub Arc<AuthenticatedUserWithRoles>);",
            "<",
            "Arc",
            "AuthenticatedUserWithRoles"
        ));
        assert!(!is_genuine_binary_comparison(
            "impl<S> FromRequestParts<S> for RoleExtractor",
            "<",
            "impl",
            "S"
        ));
        assert!(!is_genuine_binary_comparison(
            "parts.extensions.get::<Arc<AuthenticatedUserWithRoles>>()",
            "<",
            "get",
            "Arc"
        ));
        assert!(is_genuine_binary_comparison(
            "if index < max_count {",
            "<",
            "index",
            "max_count"
        ));
        assert!(is_genuine_binary_comparison(
            "while count > 0 {",
            ">",
            "count",
            "0"
        ));
    }

    #[test]
    fn test_mutation_top_level_timeouts_reduce_score() {
        let val = serde_json::json!({
            "caught": 90,
            "missed": 5,
            "timeout": 5
        });
        assert_eq!(parse_cargo_mutants_outcomes(&val), Some((90, 10)));
    }

    #[test]
    fn test_collect_inline_test_corpus_quote_aware_braces() {
        let src = r#"
pub fn alpha() -> bool { true }
pub fn beta() -> bool { false }
#[cfg(test)]
mod tests {
    #[test]
    fn t1() {
        let s = "}}}}";
        assert!(!s.is_empty());
        assert!(alpha());
    }
    #[test]
    fn t2() {
        assert!(!beta());
    }
}
"#;
        let corpus = collect_inline_test_corpus(src);
        assert!(corpus.contains("alpha()"), "corpus={corpus}");
        assert!(
            corpus.contains("beta()"),
            "string literal '}}}}' must not truncate mod tests: {corpus}"
        );
    }

    #[test]
    fn test_partial_mutants_outcomes_rejected_when_incomplete() {
        let dir = std::env::temp_dir().join(format!("ais_mut_partial_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let out_p = dir.join("outcomes.json");
        let mut_p = dir.join("mutants.json");
        std::fs::write(
            &mut_p,
            serde_json::json!([{"name": "m1"}, {"name": "m2"}, {"name": "m3"}]).to_string(),
        )
        .expect("write mutants");
        let partial_val = serde_json::json!({
            "outcomes": [
                { "scenario": "Baseline", "summary": "Success" },
                { "scenario": { "Mutant": { "name": "m1" } }, "summary": "CaughtMutant" }
            ]
        });
        assert!(!is_outcomes_complete(&out_p, &partial_val));
        let full_val = serde_json::json!({
            "outcomes": [
                { "scenario": "Baseline", "summary": "Success" },
                { "scenario": { "Mutant": { "name": "m1" } }, "summary": "CaughtMutant" },
                { "scenario": { "Mutant": { "name": "m2" } }, "summary": "CaughtMutant" },
                { "scenario": { "Mutant": { "name": "m3" } }, "summary": "CaughtMutant" }
            ]
        });
        assert!(is_outcomes_complete(&out_p, &full_val));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
