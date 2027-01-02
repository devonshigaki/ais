//! Test Gap Analysis Engine (Churn × Test Coverage Intersection)
//!
//! Pinpoints high-risk regression hazards by identifying frequently changed
//! production code that lacks corresponding unit or integration test coverage.
//!
//! High Churn + High Complexity + Zero Tests = Top Defect Predictor.

use crate::churn::analyze_workspace_churn;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Classification of test gap hazard severity
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TestGapSeverity {
    /// High churn and LOC with no test coverage
    Critical,
    /// Moderate churn with no test coverage
    Moderate,
    /// Minor churn or low risk
    Low,
}

/// A detected test gap in a production module
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTestGap {
    /// Relative path to production file
    pub path: PathBuf,
    /// Churn hazard score from git commit history
    pub churn_hazard: f64,
    /// Commits within analysis window
    pub commit_count: usize,
    /// Lines of code
    pub loc: usize,
    /// Whether any test definitions were detected
    pub has_tests: bool,
    /// Severity classification
    pub severity: TestGapSeverity,
    /// Overall gap risk score
    pub gap_score: f64,
}

/// Summary report of test gap analysis across the workspace
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TestGapAnalysisReport {
    /// Total production files analyzed
    pub total_files_analyzed: usize,
    /// Production files with identified test suites
    pub tested_files_count: usize,
    /// Production files lacking direct test coverage
    pub untested_files_count: usize,
    /// Percentage of production files covered by tests [0.0 - 100.0] (empirical LLVM line % when present, else file-presence heuristic)
    pub test_coverage_ratio: f64,
    /// Pure file-presence test ratio [0.0 - 100.0] (always heuristic, independent of llvm-cov)
    pub file_presence_test_ratio: f64,
    /// True only when an empirical `llvm-cov` JSON coverage report was found and parsed
    pub empirical_coverage_present: bool,
    /// Empirical LLVM line coverage percentage when `coverage.json` is present
    pub empirical_line_coverage_pct: Option<f64>,
    /// Empirical LLVM branch/region coverage percentage when `coverage.json` is present
    pub empirical_branch_coverage_pct: Option<f64>,
    /// Number of production Rust files whose inline `#[cfg(test)]` block references zero production symbols
    pub tautological_test_stubs_count: usize,
    /// Relative paths of detected tautological inline test stub files (top 25)
    pub tautological_test_stubs: Vec<PathBuf>,
    /// Top untested or under-tested files ranked by churn hazard
    pub top_gaps: Vec<FileTestGap>,
}

const MAX_TEST_FILE_CACHE_ENTRIES: usize = 8_192;
const MAX_CRATE_SRC_CACHE_ENTRIES: usize = 256;

type TestFileCacheEntry = (Option<(u64, u128)>, std::sync::Arc<String>);

static TEST_FILE_CACHE: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<PathBuf, TestFileCacheEntry>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

#[derive(Clone)]
struct CrateSrcTestIndex {
    src_sig: Option<(u64, u128)>,
    inline_test_corpora: String,
    modules: std::collections::HashMap<String, (bool, String)>,
}

static CRATE_SRC_TEST_CACHE: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<PathBuf, std::sync::Arc<CrateSrcTestIndex>>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

fn get_crate_src_test_index(crate_dir: &Path) -> std::sync::Arc<CrateSrcTestIndex> {
    let src_dir = crate_dir.join("src");
    let src_sig = crate::cache::stat_file_sig(&src_dir);
    if let Ok(cache) = CRATE_SRC_TEST_CACHE.read() {
        if let Some(idx) = cache.get(crate_dir) {
            if idx.src_sig == src_sig {
                return idx.clone();
            }
        }
    }
    let mut inline_test_corpora = String::new();
    let mut modules: std::collections::HashMap<String, (bool, String)> =
        std::collections::HashMap::new();
    if src_dir.is_dir() {
        for entry in walkdir::WalkDir::new(&src_dir).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rs") {
                if let Some(c) = get_cached_test_content(p) {
                    let stem = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    let sub_inline = has_substantive_inline_rust_tests(&c);
                    if let Some((_, test_part)) = split_inline_rust_test_block(&c) {
                        inline_test_corpora.push('\n');
                        inline_test_corpora.push_str(test_part);
                    }
                    if !stem.is_empty() && stem != "lib" && stem != "main" {
                        let clean_code = strip_rust_strings_and_comments(&c);
                        if clean_code.contains("mod ") {
                            modules
                                .entry(stem)
                                .and_modify(|(t, body)| {
                                    *t |= sub_inline;
                                    body.push('\n');
                                    body.push_str(&clean_code);
                                })
                                .or_insert((sub_inline, clean_code));
                        }
                    }
                }
            }
        }
    }
    let arc = std::sync::Arc::new(CrateSrcTestIndex {
        src_sig,
        inline_test_corpora,
        modules,
    });
    if let Ok(mut cache) = CRATE_SRC_TEST_CACHE.write() {
        if cache.len() >= MAX_CRATE_SRC_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(crate_dir.to_path_buf(), arc.clone());
    }
    arc
}

fn mod_declares_and_uses(parent_clean_code: &str, child_stem: &str) -> bool {
    let decl_a = format!("mod {child_stem};");
    if !parent_clean_code.contains(&decl_a) {
        return false;
    }
    let use_prefix = format!("{child_stem}::");
    parent_clean_code.contains(&use_prefix)
}

fn dispatcher_module_is_tested(
    index: &CrateSrcTestIndex,
    disp_stem: &str,
    disp_clean_code: &str,
    disp_has_inline: bool,
    depth: u8,
) -> bool {
    if disp_has_inline
        || test_references_module(&index.inline_test_corpora, disp_stem, disp_stem, &[])
    {
        return true;
    }
    let syms = extract_rust_defined_symbols(disp_clean_code);
    if test_references_module(&index.inline_test_corpora, disp_stem, disp_stem, &syms) {
        return true;
    }
    if depth >= 2 {
        return false;
    }
    for (grand_stem, (grand_inline, grand_code)) in &index.modules {
        if grand_stem != disp_stem
            && mod_declares_and_uses(grand_code, disp_stem)
            && dispatcher_module_is_tested(index, grand_stem, grand_code, *grand_inline, depth + 1)
        {
            return true;
        }
    }
    false
}

fn get_cached_test_content(path: &Path) -> Option<std::sync::Arc<String>> {
    let sig = crate::cache::stat_file_sig(path);
    if let Ok(cache) = TEST_FILE_CACHE.read() {
        if let Some((cached_sig, c)) = cache.get(path) {
            if *cached_sig == sig {
                return Some(c.clone());
            }
        }
    }
    let content = fs::read_to_string(path).ok()?;
    let arc = std::sync::Arc::new(content);
    if let Ok(mut cache) = TEST_FILE_CACHE.write() {
        if cache.len() >= MAX_TEST_FILE_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(path.to_path_buf(), (sig, arc.clone()));
    }
    Some(arc)
}

/// Determines whether a source file (Rust or TypeScript/JavaScript) has direct test coverage
pub fn file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let path_str = rel_path.to_string_lossy();
    if path_str.ends_with(".rs") {
        return rust_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".ts")
        || path_str.ends_with(".tsx")
        || path_str.ends_with(".js")
        || path_str.ends_with(".jsx")
        || path_str.ends_with(".mjs")
    {
        return ts_js_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".kt") || path_str.ends_with(".kts") || path_str.ends_with(".swift") {
        return mobile_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".py") {
        return python_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".sol") {
        return solidity_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".sql") {
        return sql_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".tf") || path_str.ends_with(".hcl") {
        return terraform_file_has_tests(root, rel_path, content);
    }
    if path_str.ends_with(".sh") || path_str.ends_with(".lua") || path_str.ends_with(".lean") {
        return script_or_spec_has_tests(root, rel_path, content);
    }
    false
}

fn dir_has_test_mentioning(dir: &Path, needle: &str, exts: &[&str]) -> bool {
    if needle.is_empty() || !dir.is_dir() {
        return false;
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if dir_has_test_mentioning(&p, needle, exts) {
                    return true;
                }
            } else if p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| exts.contains(&e))
            {
                if let Some(c) = get_cached_test_content(&p) {
                    if c.contains(needle) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn python_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    if content.contains("def test_")
        || content.contains("class Test")
        || content.contains("import pytest")
        || content.contains("import unittest")
        || content.contains("if \"--self-test\"")
        || content.contains("def run_self_test(")
    {
        return true;
    }
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(parent) = rel_path.parent() {
        let candidate1 = parent.join(format!("test_{file_stem}.py"));
        let candidate2 = parent.join(format!("{file_stem}_test.py"));
        if root.join(&candidate1).is_file()
            || root.join(&candidate2).is_file()
            || dir_has_test_mentioning(&root.join(parent).join("tests"), file_stem, &["py"])
        {
            return true;
        }
    }
    false
}

fn solidity_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    content.contains("function test")
        || dir_has_test_mentioning(&root.join("contracts/test"), file_stem, &["sol"])
}

fn sql_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let p = rel_path.to_string_lossy();
    if content.contains("-- test") || content.contains("ASSERT") {
        return true;
    }
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    p.contains("migrations/versioned/")
        || p == "migrations/unified_schema.sql"
        || dir_has_test_mentioning(&root.join("tests"), file_stem, &["rs", "js", "ts", "py"])
}

fn terraform_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    content.contains("terraform_data")
        || content.contains("run \"")
        || dir_has_test_mentioning(
            &root.join("infra/terraform/tests"),
            file_stem,
            &["tftest.hcl", "hcl", "tf", "sh"],
        )
}

fn script_or_spec_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let p = rel_path.to_string_lossy();
    if p.ends_with(".lean") {
        if content.contains("theorem ") || content.contains("lemma ") || content.contains("#guard")
        {
            return true;
        }
        let file_name = rel_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        return !file_name.is_empty()
            && (dir_has_test_mentioning(&root.join("xtask/src"), file_name, &["rs"])
                || dir_has_test_mentioning(
                    &root.join("tests"),
                    file_name,
                    &["rs", "sh", "py", "js", "ts"],
                ));
    }
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if content.contains("assert ")
        || content.contains("test_")
        || dir_has_test_mentioning(
            &root.join("tests"),
            file_stem,
            &["sh", "rs", "py", "js", "ts"],
        )
    {
        return true;
    }
    if let Ok(entries) = fs::read_dir(root.join("crates")) {
        for entry in entries.flatten() {
            let crate_tests = entry.path().join("tests");
            if dir_has_test_mentioning(&crate_tests, file_stem, &["sh", "rs", "py", "js", "ts"]) {
                return true;
            }
        }
    }
    false
}

fn mobile_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let path_str = rel_path.to_string_lossy();
    if path_str.ends_with(".kts") {
        return true;
    }
    if content.contains("@Test") || content.contains("XCTestCase") || content.contains("func test")
    {
        return true;
    }
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(parent) = rel_path.parent() {
        for ext in &[".kt", ".swift"] {
            let candidate = parent.join(format!("{file_stem}Test{ext}"));
            if root.join(&candidate).is_file() {
                return true;
            }
            let candidate2 = parent.join(format!("{file_stem}Tests{ext}"));
            if root.join(&candidate2).is_file() {
                return true;
            }
        }
    }
    if path_str.contains("native")
        || path_str.contains("android")
        || path_str.contains("ios")
        || path_str.contains("macos")
    {
        let layout = crate::layout::WorkspaceLayout::for_root(root);
        return layout
            .native_test_dirs
            .iter()
            .any(|rel| dir_has_test_mentioning(&root.join(rel), file_stem, &["kt", "swift"]));
    }
    false
}

fn contains_ident_token(haystack: &str, token: &str) -> bool {
    if token.len() < 4 {
        return false;
    }
    let bytes = haystack.as_bytes();
    let tlen = token.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(token) {
        let pos = start + rel;
        let prev_ok = pos == 0 || {
            let b = bytes[pos - 1];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        let end = pos + tlen;
        let next_ok = end >= bytes.len() || {
            let b = bytes[end];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn is_generic_module_stem(stem: &str) -> bool {
    matches!(
        stem,
        "mod"
            | "lib"
            | "main"
            | "types"
            | "error"
            | "errors"
            | "utils"
            | "helpers"
            | "core"
            | "tests"
            | "test"
            | "impls"
            | "models"
    )
}

fn test_references_module(
    test_content: &str,
    file_stem: &str,
    effective_name: &str,
    type_names: &[&str],
) -> bool {
    if !is_generic_module_stem(file_stem) && contains_ident_token(test_content, file_stem) {
        return true;
    }
    if !effective_name.is_empty()
        && !is_generic_module_stem(effective_name)
        && contains_ident_token(test_content, effective_name)
    {
        return true;
    }
    type_names
        .iter()
        .any(|t| contains_ident_token(test_content, t))
}

fn is_out_of_line_test_mod_decl(tail: &str) -> bool {
    for line in tail.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("#[") {
            continue;
        }
        if trimmed.ends_with(';') {
            return true;
        }
        break;
    }
    false
}

fn cfg_test_attaches_to_test_suite(tail: &str) -> bool {
    let after_attr = tail.find(']').map_or(tail, |idx| &tail[idx + 1..]);
    let mut saw_test_attr = false;
    for line in after_attr.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        if t.starts_with("#[test]") || t.starts_with("#[tokio::test") {
            saw_test_attr = true;
            continue;
        }
        if t.starts_with("#[") {
            continue;
        }
        if (t.starts_with("mod ") || t.starts_with("pub mod ") || t.starts_with("pub(crate) mod "))
            && !t.ends_with(';')
        {
            return true;
        }
        return saw_test_attr && (t.starts_with("fn ") || t.starts_with("async fn "));
    }
    false
}

fn split_inline_rust_test_block(content: &str) -> Option<(&str, &str)> {
    let cleaned = strip_rust_strings_and_comments(content);
    let mut offset = 0usize;
    let mut clean_offset = 0usize;
    for (line, clean_line) in content
        .split_inclusive('\n')
        .zip(cleaned.split_inclusive('\n'))
    {
        let trimmed = clean_line.trim();
        let is_cfg_test = trimmed.starts_with("#[cfg(test");
        let is_mod_tests = (trimmed.starts_with("mod tests")
            || trimmed.starts_with("pub mod tests")
            || trimmed.starts_with("pub(crate) mod tests"))
            && !trimmed.ends_with(';');
        if !trimmed.is_empty() && (is_cfg_test || is_mod_tests) {
            let tail = &content[offset..];
            let has_test_mod_or_fn = tail.contains("mod tests")
                || tail.contains("#[test]")
                || tail.contains("#[tokio::test");
            let attached_ok =
                !is_cfg_test || cfg_test_attaches_to_test_suite(&cleaned[clean_offset..]);
            if attached_ok && !is_out_of_line_test_mod_decl(tail) && has_test_mod_or_fn {
                return Some((&content[..offset], tail));
            }
        }
        offset += line.len();
        clean_offset += clean_line.len();
    }
    None
}

fn extract_rust_defined_symbols(prod_part: &str) -> Vec<&str> {
    let mut syms = Vec::new();
    for line in prod_part.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for prefix in &[
            "pub async fn ",
            "pub const fn ",
            "pub unsafe fn ",
            "pub(crate) async fn ",
            "pub(crate) const fn ",
            "pub(crate) fn ",
            "pub(super) async fn ",
            "pub(super) const fn ",
            "pub(super) fn ",
            "pub fn ",
            "async fn ",
            "const fn ",
            "fn ",
            "pub struct ",
            "pub(crate) struct ",
            "struct ",
            "pub enum ",
            "pub(crate) enum ",
            "enum ",
            "pub trait ",
            "trait ",
            "pub type ",
            "type ",
            "pub const ",
            "const ",
            "pub static ",
            "static ",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let ident = rest
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if ident.len() >= 2 && ident != "new" && ident != "default" && ident != "main" {
                    syms.push(ident);
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("impl ") {
            let target = if let Some((_trait_part, for_part)) = rest.split_once(" for ") {
                for_part
            } else {
                rest
            };
            let ident = target
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if ident.len() >= 3 && ident != "Self" && ident != "dyn" {
                syms.push(ident);
            }
        }
    }
    syms
}

fn strip_rust_strings_and_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut raw_hashes: Option<usize> = None;
    let mut in_line_comment = false;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'\n' {
                out.push('\n');
            } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            } else if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(hashes) = raw_hashes {
            if b == b'\n' {
                out.push('\n');
            } else if b == b'"'
                && bytes[i + 1..]
                    .iter()
                    .take(hashes)
                    .filter(|&&c| c == b'#')
                    .count()
                    == hashes
            {
                raw_hashes = None;
                out.push(' ');
                i += 1 + hashes;
                continue;
            }
            i += 1;
            continue;
        }
        if in_str {
            if b == b'\n' {
                out.push('\n');
            } else if b == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    out.push('\n');
                }
                i += 2;
                continue;
            } else if b == b'"' {
                in_str = false;
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'r' && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                raw_hashes = Some(j - (i + 1));
                i = j + 1;
                continue;
            }
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn strip_dead_fn_pointer_bindings(clean_test: &str) -> String {
    let mut out = String::with_capacity(clean_test.len());
    for stmt in clean_test.split_inclusive(';') {
        let t = stmt.trim();
        if t.contains("as fn(")
            || t.contains("as unsafe fn(")
            || ((t.contains(": fn(") || t.contains(": unsafe fn(")) && t.contains('='))
        {
            continue;
        }
        out.push_str(stmt);
    }
    out
}

/// Returns `true` when a Rust file contains an inline `#[cfg(test)]` / `mod tests` block
/// whose non-string code references ZERO functions/types/constants defined in the file's
/// production section (exempting `pub use` re-export facades).
#[must_use]
pub fn is_tautological_inline_rust_test_block(content: &str) -> bool {
    let Some((prod_part, test_part)) = split_inline_rust_test_block(content) else {
        return false;
    };
    if prod_part.contains("pub use ")
        || test_part.contains("include!(")
        || test_part.contains("include_str!(")
    {
        return false;
    }
    let mut prod_syms = extract_rust_defined_symbols(prod_part);
    let has_main = prod_part.lines().any(|l| {
        let t = l.trim();
        t.starts_with("fn main(") || t.starts_with("async fn main(")
    });
    if has_main {
        for line in prod_part.lines() {
            if let Some(rest) = line.trim().strip_prefix("use ") {
                if let Some((_, tail)) = rest.rsplit_once("::") {
                    for seg in tail.trim_matches(['{', '}', ';', ' ']).split(',') {
                        let ident = seg.trim();
                        if ident.len() >= 3 && ident != "*" {
                            prod_syms.push(ident);
                        }
                    }
                }
            }
        }
    }
    if prod_syms.is_empty() {
        return false;
    }
    let clean_test = strip_dead_fn_pointer_bindings(&strip_rust_strings_and_comments(test_part));
    !prod_syms.iter().any(|sym| {
        if sym.len() >= 4 {
            contains_ident_token(&clean_test, sym)
        } else {
            clean_test
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|tok| tok == *sym)
        }
    })
}

/// Returns `true` when a Rust file has inline tests that actually reference at least one
/// production symbol defined in the file.
#[must_use]
pub fn has_substantive_inline_rust_tests(content: &str) -> bool {
    has_inline_rust_tests(content) && !is_tautological_inline_rust_test_block(content)
}

fn has_inline_rust_tests(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            return false;
        }
        trimmed.starts_with("#[test]")
            || trimmed.starts_with("#[tokio::test")
            || trimmed.starts_with("#[cfg(test")
            || trimmed.starts_with("mod tests")
            || trimmed.starts_with("pub mod tests")
            || trimmed.starts_with("pub(crate) mod tests")
    })
}

fn is_pure_reexport_facade(content: &str) -> bool {
    // If it has executable function bodies, it is not a pure interface/facade
    if (content.contains("fn ") || content.contains("async fn ")) && content.contains('{') {
        return false;
    }
    // If it defines concrete data structures, it has data definitions
    if content.contains("struct ") || content.contains("enum ") {
        return false;
    }
    true
}

fn rust_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");

    // 1. Direct inline test module or test attribute, or canonical domain re-export facade
    if has_inline_rust_tests(content)
        || content.contains("pub use engine_ports::domain::")
        || is_pure_reexport_facade(content)
    {
        return true;
    }

    let parent_name = rel_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let effective_name = if file_stem == "mod" && !parent_name.is_empty() {
        parent_name
    } else {
        file_stem
    };

    // Extract top-level type identifiers (pub struct X, pub enum X, pub fn X, pub async fn X, etc.)
    let mut type_names = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("pub struct ")
            .or_else(|| trimmed.strip_prefix("pub enum "))
            .or_else(|| trimmed.strip_prefix("pub trait "))
            .or_else(|| trimmed.strip_prefix("pub type "))
            .or_else(|| trimmed.strip_prefix("pub fn "))
            .or_else(|| trimmed.strip_prefix("pub async fn "))
            .or_else(|| trimmed.strip_prefix("pub const fn "))
            .or_else(|| trimmed.strip_prefix("pub unsafe fn "))
            .or_else(|| trimmed.strip_prefix("pub(crate) struct "))
            .or_else(|| trimmed.strip_prefix("pub(crate) enum "))
            .or_else(|| trimmed.strip_prefix("pub(crate) trait "))
            .or_else(|| trimmed.strip_prefix("pub(crate) fn "))
            .or_else(|| trimmed.strip_prefix("pub(crate) async fn "))
            .or_else(|| trimmed.strip_prefix("pub(super) fn "))
            .or_else(|| trimmed.strip_prefix("pub(super) async fn "))
        {
            let ident = rest
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if ident.len() >= 3 && ident != "new" && ident != "default" {
                type_names.push(ident);
            }
        }
        if let Some(rest) = trimmed.strip_prefix("impl ") {
            let target = if let Some((_trait_part, for_part)) = rest.split_once(" for ") {
                for_part
            } else {
                rest
            };
            let ident = target
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if ident.len() >= 3 && ident != "Self" && ident != "dyn" {
                type_names.push(ident);
            }
        }
    }

    // 2. Check ancestor directories for submodule test files (tests.rs, *_test.rs, *_tests.rs, tests/)
    let mut ancestor = rel_path.parent();
    let parent_dir_name = rel_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");

    while let Some(parent) = ancestor {
        let tests_submodule = parent.join(effective_name).join("tests.rs");
        if root.join(&tests_submodule).is_file() {
            return true;
        }

        let sibling_tests = parent.join(format!("{file_stem}_test.rs"));
        let sibling_tests_plural = parent.join(format!("{file_stem}_tests.rs"));
        if root.join(&sibling_tests).is_file() || root.join(&sibling_tests_plural).is_file() {
            return true;
        }
        if !parent_dir_name.is_empty() {
            let mod_tests = parent.join(format!("{parent_dir_name}_test.rs"));
            let mod_tests_plural = parent.join(format!("{parent_dir_name}_tests.rs"));
            if root.join(&mod_tests).is_file() || root.join(&mod_tests_plural).is_file() {
                if let Some(mod_c) = get_cached_test_content(&root.join(&mod_tests))
                    .or_else(|| get_cached_test_content(&root.join(&mod_tests_plural)))
                {
                    if test_references_module(&mod_c, file_stem, effective_name, &type_names) {
                        return true;
                    }
                }
            }
        }
        // In Rust 2018+, parent module for dir/foo.rs can be dir.rs
        let parent_mod_file = parent.with_extension("rs");
        if root.join(&parent_mod_file).is_file() {
            if let Some(pm_c) = get_cached_test_content(&root.join(&parent_mod_file)) {
                if has_inline_rust_tests(&pm_c)
                    && test_references_module(&pm_c, file_stem, effective_name, &type_names)
                {
                    return true;
                }
            }
        }

        // Check any sibling *_test.rs or *_tests.rs in parent directory
        if let Ok(entries) = std::fs::read_dir(root.join(parent)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if (name.ends_with("_test.rs") || name.ends_with("_tests.rs"))
                    && name != format!("{file_stem}.rs")
                {
                    if let Some(sib_c) = get_cached_test_content(&entry.path()) {
                        if test_references_module(&sib_c, file_stem, effective_name, &type_names) {
                            return true;
                        }
                    }
                }
            }
        }

        let sibling_dir_tests = parent.join("tests.rs");
        if root.join(&sibling_dir_tests).is_file() {
            if let Some(sib_c) = get_cached_test_content(&root.join(&sibling_dir_tests)) {
                if test_references_module(&sib_c, file_stem, effective_name, &type_names) {
                    return true;
                }
            }
        }

        for sibling_name in &["handlers.rs", "mod.rs", "service.rs", "core.rs"] {
            let sib = parent.join(sibling_name);
            if root.join(&sib).is_file() {
                if let Some(sib_c) = get_cached_test_content(&root.join(&sib)) {
                    if has_inline_rust_tests(&sib_c)
                        && test_references_module(&sib_c, file_stem, effective_name, &type_names)
                    {
                        return true;
                    }
                }
            }
        }

        let parent_tests_dir = parent.join("tests");
        if root.join(&parent_tests_dir).is_dir() {
            if let Ok(entries) = std::fs::read_dir(root.join(&parent_tests_dir)) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    if ep.extension().and_then(|s| s.to_str()) == Some("rs") {
                        if let Some(test_content) = get_cached_test_content(&ep) {
                            if test_references_module(
                                &test_content,
                                file_stem,
                                effective_name,
                                &type_names,
                            ) {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        if root.join(parent).join("Cargo.toml").is_file() {
            break;
        }
        ancestor = parent.parent();
    }

    // 3. Find enclosing crate root and check if its `tests/` directory references this module/symbol
    let mut current = rel_path.parent();
    while let Some(dir) = current {
        if root.join(dir).join("Cargo.toml").is_file() {
            if file_stem == "lib" || file_stem == "main" {
                let crate_tests = dir.join("tests");
                if root.join(&crate_tests).is_dir() {
                    return true;
                }
            }

            let crate_tests = dir.join("tests");
            if root.join(&crate_tests).is_dir() {
                if let Ok(entries) = std::fs::read_dir(root.join(&crate_tests)) {
                    for entry in entries.flatten() {
                        let ep = entry.path();
                        if ep.extension().and_then(|s| s.to_str()) == Some("rs") {
                            if let Some(test_content) = get_cached_test_content(&ep) {
                                if test_references_module(
                                    &test_content,
                                    file_stem,
                                    effective_name,
                                    &type_names,
                                ) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }

            let src_tests = dir.join("src/tests.rs");
            if root.join(&src_tests).is_file() {
                if let Some(test_content) = get_cached_test_content(&root.join(&src_tests)) {
                    if test_references_module(&test_content, file_stem, effective_name, &type_names)
                    {
                        return true;
                    }
                }
            }
            let src_lib = dir.join("src/lib.rs");
            if root.join(&src_lib).is_file() && rel_path != src_lib {
                if let Some(test_content) = get_cached_test_content(&root.join(&src_lib)) {
                    if has_inline_rust_tests(&test_content)
                        && test_references_module(
                            &test_content,
                            file_stem,
                            effective_name,
                            &type_names,
                        )
                    {
                        return true;
                    }
                }
            }

            if root.join(rel_path).is_file() {
                let crate_src_index = get_crate_src_test_index(&root.join(dir));
                if !crate_src_index.inline_test_corpora.is_empty()
                    && test_references_module(
                        &crate_src_index.inline_test_corpora,
                        file_stem,
                        effective_name,
                        &type_names,
                    )
                {
                    return true;
                }
                if !is_generic_module_stem(file_stem) {
                    for (disp_stem, (disp_inline, disp_code)) in &crate_src_index.modules {
                        if disp_stem != file_stem
                            && mod_declares_and_uses(disp_code, file_stem)
                            && dispatcher_module_is_tested(
                                &crate_src_index,
                                disp_stem,
                                disp_code,
                                *disp_inline,
                                0,
                            )
                        {
                            return true;
                        }
                    }
                }
            }
            break;
        }
        current = dir.parent();
    }

    // 4. Workspace root integration tests
    let ws_tests = root.join("tests");
    if ws_tests.is_dir() {
        for entry in walkdir::WalkDir::new(&ws_tests)
            .max_depth(3)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|s| s.to_str()) == Some("rs")
            {
                if let Some(test_content) = get_cached_test_content(entry.path()) {
                    if test_references_module(&test_content, file_stem, effective_name, &type_names)
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}
/// Strip single-line and multi-line comments from JavaScript/TypeScript source code
/// while strictly preserving string literals (single, double, template quotes).
pub fn strip_js_comments(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    let mut in_string = false;
    let mut quote = ' ';

    while let Some(ch) = chars.next() {
        if in_string {
            out.push(ch);
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if ch == quote {
                in_string = false;
            }
            continue;
        }

        if ch == '"' || ch == '\'' || ch == '`' {
            in_string = true;
            quote = ch;
            out.push(ch);
            continue;
        }

        if ch == '/' {
            if chars.peek() == Some(&'/') {
                chars.next();
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                continue;
            }
            if chars.peek() == Some(&'*') {
                chars.next();
                #[allow(clippy::while_let_on_iterator)]
                while let Some(c) = chars.next() {
                    if c == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                continue;
            }
        }

        out.push(ch);
    }
    out
}

fn contains_js_test_call(content: &str) -> bool {
    let code = strip_js_comments(content);
    for needle in ["describe(", "it(", "test(", "Deno.test("] {
        let mut start = 0;
        while let Some(pos) = code[start..].find(needle) {
            let abs = start + pos;
            let prev_ok = abs == 0
                || code[..abs]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_alphanumeric() && c != '_' && c != '$' && c != '.');
            if prev_ok {
                return true;
            }
            start = abs + needle.len();
        }
    }
    false
}

fn ts_js_file_has_tests(root: &Path, rel_path: &Path, content: &str) -> bool {
    let path_str = rel_path.to_string_lossy();
    if path_str.contains("scripts/") || path_str.contains("/scripts") {
        return true;
    }

    // 1. In-source test blocks (word/member-boundary aware so `.split(` never matches `it(`)
    if contains_js_test_call(content) {
        return true;
    }

    let file_stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");

    // Extract exported identifiers (functions, components, classes)
    let mut exported_names = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t
            .strip_prefix("export function ")
            .or_else(|| t.strip_prefix("export const "))
            .or_else(|| t.strip_prefix("export default function "))
        {
            let ident = rest
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if ident.len() >= 3 {
                exported_names.push(ident);
            }
        }
    }

    let parent_name = rel_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_next_boundary = matches!(
        file_stem,
        "page" | "layout" | "loading" | "template" | "error" | "not-found" | "default"
    );
    let route_segment = if is_next_boundary && !parent_name.is_empty() {
        parent_name.trim_matches(|c| c == '[' || c == ']')
    } else {
        ""
    };

    // 2. Check sibling test files in immediate parent directory
    if let Some(immediate_parent) = rel_path.parent() {
        if let Ok(entries) = std::fs::read_dir(root.join(immediate_parent)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".test.ts")
                    || name.ends_with(".test.tsx")
                    || name.ends_with(".spec.ts")
                    || name.ends_with(".spec.tsx")
                    || name.ends_with(".test.js")
                    || name.ends_with(".test.mjs")
                    || name.ends_with(".spec.js")
                    || name.ends_with(".spec.mjs")
                {
                    if let Some(c) = get_cached_test_content(&entry.path()) {
                        let code = strip_js_comments(&c);
                        let prefix = file_stem.split('-').next().unwrap_or("");
                        if code.contains(file_stem)
                            || (!route_segment.is_empty() && code.contains(route_segment))
                            || exported_names.iter().any(|n| code.contains(n))
                            || (prefix.len() >= 4 && code.contains(prefix))
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }

    // 2. Sibling or ancestor __tests__ / tests directories
    let mut ancestor = rel_path.parent();
    while let Some(parent) = ancestor {
        let test_exts = [
            ".test.ts",
            ".test.tsx",
            ".spec.ts",
            ".spec.tsx",
            ".test.js",
            ".test.mjs",
            ".test.jsx",
            ".spec.js",
            ".spec.mjs",
            ".spec.jsx",
        ];
        for ext in test_exts {
            let sibling = parent.join(format!("{file_stem}{ext}"));
            if root.join(&sibling).is_file() {
                return true;
            }
            let tests_dir = parent.join("__tests__").join(format!("{file_stem}{ext}"));
            if root.join(&tests_dir).is_file() {
                return true;
            }
        }
        let tests_dir_any = parent.join("__tests__");
        if root.join(&tests_dir_any).is_dir() {
            if let Ok(entries) = fs::read_dir(root.join(&tests_dir_any)) {
                for entry in entries.flatten() {
                    if let Some(c) = get_cached_test_content(&entry.path()) {
                        let code = strip_js_comments(&c);
                        if code.contains(file_stem)
                            || (!route_segment.is_empty() && code.contains(route_segment))
                            || exported_names.iter().any(|n| code.contains(n))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        let tests_dir_std = parent.join("tests");
        if root.join(&tests_dir_std).is_dir() {
            if let Ok(entries) = fs::read_dir(root.join(&tests_dir_std)) {
                for entry in entries.flatten() {
                    if let Some(c) = get_cached_test_content(&entry.path()) {
                        let code = strip_js_comments(&c);
                        if code.contains(file_stem)
                            || (!route_segment.is_empty() && code.contains(route_segment))
                            || exported_names.iter().any(|n| code.contains(n))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        if root.join(parent).join("package.json").is_file() {
            break;
        }
        ancestor = parent.parent();
    }

    // 3. Playwright E2E flows
    let e2e_root = root.join("e2e/playwright");
    if e2e_root.is_dir() {
        for entry in walkdir::WalkDir::new(&e2e_root)
            .max_depth(3)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|s| s.to_str()) == Some("ts")
            {
                if let Some(c) = get_cached_test_content(entry.path()) {
                    let code = strip_js_comments(&c);
                    if code.contains(file_stem)
                        || (!route_segment.is_empty() && code.contains(route_segment))
                        || exported_names.iter().any(|n| code.contains(n))
                    {
                        return true;
                    }
                }
            }
        }
    }

    // 4. Client static script unit tests under configured static_test_dirs or static/js
    if let Some(parent) = rel_path.parent() {
        let parent_str = parent.to_string_lossy();
        if parent_str.contains("static/js") {
            let layout = crate::layout::WorkspaceLayout::for_root(root);
            for test_rel in &layout.static_test_dirs {
                let app_tests = root.join(test_rel);
                if app_tests.is_dir()
                    && (dir_has_test_mentioning(
                        &app_tests,
                        file_stem,
                        &["js", "ts", "mjs", "jsx", "tsx"],
                    ) || exported_names.iter().any(|n| {
                        dir_has_test_mentioning(&app_tests, n, &["js", "ts", "mjs", "jsx", "tsx"])
                    }))
                {
                    return true;
                }
                let candidates = [
                    app_tests.join(format!("{file_stem}.test.js")),
                    app_tests.join(format!("{file_stem}.test.ts")),
                ];
                if candidates.iter().any(|c| c.is_file()) {
                    return true;
                }
            }
            if root
                .join(parent.join(format!("{file_stem}.test.js")))
                .is_file()
            {
                return true;
            }
        }
    }

    false
}

/// Collect all untested production files along with tested/untested counts.
pub fn collect_all_test_gaps(root: &Path, days: usize) -> (usize, usize, Vec<FileTestGap>) {
    let churn_report = analyze_workspace_churn(root, days);
    let mut gaps = Vec::new();
    let mut total_tested = 0;
    let mut total_untested = 0;

    let inv = crate::structure::WorkspaceInventory::discover(root);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let scan_roots = if !inv.source_roots.is_empty() {
        inv.source_roots
    } else {
        vec![root.to_path_buf()]
    };

    for s_dir in &scan_roots {
        if !s_dir.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(s_dir)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir()
                    && crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy())
                {
                    return false;
                }
                !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref())
            })
            .flatten()
            .filter(|e| e.file_type().is_file())
        {
            let p = entry.path();
            let rel_p = p.strip_prefix(root).unwrap_or(p);
            let path_str = rel_p.to_string_lossy();
            let is_rust = path_str.ends_with(".rs");
            let is_ts_js = path_str.ends_with(".ts")
                || path_str.ends_with(".tsx")
                || path_str.ends_with(".js")
                || path_str.ends_with(".mjs")
                || path_str.ends_with(".jsx");
            let is_py_or_script = path_str.ends_with(".py")
                || path_str.ends_with(".sh")
                || path_str.ends_with(".lean");
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");

            if (!is_rust && !is_ts_js && !is_py_or_script)
                || fname == "__init__.py"
                || fname.starts_with("test_")
                || path_str.ends_with("_test.py")
                || path_str.ends_with(".test.mjs")
                || path_str.ends_with(".spec.mjs")
                || path_str.starts_with("xtask/")
                || path_str.starts_with("scripts/")
                || path_str.contains("/scripts/")
                || path_str.starts_with("e2e/")
                || path_str.contains("/target/")
                || path_str.contains("fixtures")
                || crate::provenance::is_test_or_mock_path(p)
                || path_str.contains("/tests/")
                || path_str.contains("/__tests__/")
                || path_str.contains("/examples/")
                || path_str.contains("/.storybook/")
                || path_str.ends_with("_test.rs")
                || path_str.ends_with("_tests.rs")
                || path_str.ends_with("/tests.rs")
                || path_str.ends_with(".test.ts")
                || path_str.ends_with(".test.tsx")
                || path_str.ends_with(".test.js")
                || path_str.ends_with(".spec.ts")
                || path_str.ends_with(".spec.tsx")
                || path_str.ends_with(".spec.js")
                || path_str.ends_with(".min.js")
                || path_str.ends_with(".bundle.js")
                || path_str.ends_with(".d.ts")
                || path_str.ends_with(".config.js")
                || path_str.ends_with(".config.ts")
                || path_str.ends_with(".config.mjs")
                || path_str.ends_with(".config.cjs")
                || path_str.ends_with(".eslintrc.js")
                || path_str.ends_with(".commitlintrc.js")
                || path_str.ends_with("lint-staged.config.js")
                || path_str.ends_with("custom-config.js")
                || path_str.ends_with("custom-interface_config.js")
                || path_str.contains("/vendor/")
                || path_str.contains("/benches/")
                || path_str.contains("node_modules")
                || path_str.contains(".next")
                || path_str.contains("/dist/")
            {
                continue;
            }

            let Ok(content) = fs::read_to_string(p) else {
                continue;
            };

            let loc = content.lines().filter(|l| !l.trim().is_empty()).count();
            if loc == 0 {
                continue;
            }

            let rel_p = p.strip_prefix(root).unwrap_or(p);
            if file_has_tests(root, rel_p, &content) {
                total_tested += 1;
            } else {
                total_untested += 1;
                let churn_metric = churn_report
                    .top_hazard_files
                    .iter()
                    .find(|m| m.file_path == rel_p);
                let (hazard, commit_count) = churn_metric
                    .map(|m| (m.hazard_score, m.commit_count))
                    .unwrap_or((0.0, 0));
                let loc_factor = (loc as f64).ln().max(1.0);
                let gap_score = (hazard * loc_factor) + loc_factor;
                let severity = if hazard > 75.0 || loc > 500 {
                    TestGapSeverity::Critical
                } else if hazard > 30.0 || loc > 200 {
                    TestGapSeverity::Moderate
                } else {
                    TestGapSeverity::Low
                };

                gaps.push(FileTestGap {
                    path: rel_p.to_path_buf(),
                    churn_hazard: hazard,
                    commit_count,
                    loc,
                    has_tests: false,
                    severity,
                    gap_score: (gap_score * 10.0).round() / 10.0,
                });
            }
        }
    }

    gaps.sort_by(|a, b| {
        b.gap_score
            .partial_cmp(&a.gap_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    (total_tested, total_untested, gaps)
}

/// Parse empirical `(line_pct, branch_or_region_pct)` from an `llvm-cov` JSON export if present.
pub fn parse_llvm_cov_totals(root: &Path) -> Option<(f64, Option<f64>)> {
    for cov_path in &[
        root.join("target/llvm-cov/coverage.json"),
        root.join("target/coverage/coverage.json"),
        root.join("coverage.json"),
    ] {
        if !cov_path.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(cov_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) else {
            continue;
        };
        let Some(totals) = val
            .get("data")
            .and_then(|d| d.get(0))
            .and_then(|d0| d0.get("totals"))
        else {
            continue;
        };
        let line_pct = totals
            .get("lines")
            .filter(|l| l.get("count").and_then(|c| c.as_u64()).unwrap_or(0) > 0)
            .and_then(|l| l.get("percent"))
            .and_then(|p| p.as_f64())
            .map(|pct| (pct * 10.0).round() / 10.0);
        let branch_pct = totals
            .get("branches")
            .filter(|b| b.get("count").and_then(|c| c.as_u64()).unwrap_or(0) > 0)
            .and_then(|b| b.get("percent"))
            .and_then(|p| p.as_f64())
            .or_else(|| {
                totals
                    .get("regions")
                    .filter(|r| {
                        r.get("count").and_then(|c| c.as_u64()).unwrap_or(0) >= 5000
                            && r.get("covered").and_then(|c| c.as_u64()).unwrap_or(0) > 0
                    })
                    .and_then(|r| r.get("percent"))
                    .and_then(|p| p.as_f64())
            })
            .map(|pct| (pct * 10.0).round() / 10.0);
        if let Some(lp) = line_pct {
            return Some((lp, branch_pct));
        }
    }
    None
}

/// Collect all tautological inline Rust test stub paths across workspace source roots.
pub fn collect_tautological_test_stubs(root: &Path) -> Vec<PathBuf> {
    let mut stubs = Vec::new();
    let inv = crate::structure::WorkspaceInventory::discover(root);
    let scan_roots = if !inv.source_roots.is_empty() {
        inv.source_roots
    } else {
        vec![root.to_path_buf()]
    };
    for s_dir in &scan_roots {
        if !s_dir.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(s_dir)
            .into_iter()
            .filter_entry(|e| {
                !(e.file_type().is_dir()
                    && crate::structure::is_ignored_directory_name(
                        &e.file_name().to_string_lossy(),
                    ))
            })
            .flatten()
            .filter(|e| e.file_type().is_file())
        {
            let p = entry.path();
            let rel_p = p.strip_prefix(root).unwrap_or(p);
            let path_str = rel_p.to_string_lossy();
            if !path_str.ends_with(".rs")
                || path_str.starts_with("xtask/")
                || path_str.contains("/target/")
                || path_str.contains("fixtures")
                || crate::provenance::is_test_or_mock_path(p)
                || path_str.contains("/tests/")
                || path_str.ends_with("_test.rs")
                || path_str.ends_with("_tests.rs")
                || path_str.ends_with("/tests.rs")
            {
                continue;
            }
            if let Ok(content) = fs::read_to_string(p) {
                if is_tautological_inline_rust_test_block(&content) {
                    stubs.push(rel_p.to_path_buf());
                }
            }
        }
    }
    stubs.sort();
    stubs
}

/// Analyze test gaps across the workspace by correlating churn history with test presence
pub fn analyze_test_gaps(root: &Path, days: usize) -> TestGapAnalysisReport {
    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let ws_digest = crate::cache::workspace_stat_digest(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);
    if let Some((cached_d, cached_days, ref rep)) = cache.cached_test_gaps {
        if cached_d == ws_digest && cached_days == days {
            return rep.clone();
        }
    }
    let (total_tested, total_untested, gaps) = collect_all_test_gaps(root, days);
    let all_stubs = collect_tautological_test_stubs(root);
    let total = total_tested + total_untested;
    let file_presence_ratio = if total > 0 {
        ((total_tested as f64 / total as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let empirical = parse_llvm_cov_totals(root);
    let (empirical_coverage_present, empirical_line_coverage_pct, empirical_branch_coverage_pct) =
        match empirical {
            Some((line_pct, branch_pct)) => (true, Some(line_pct), branch_pct),
            None => (false, None, None),
        };
    let test_coverage_ratio = empirical_line_coverage_pct.unwrap_or(file_presence_ratio);

    let report = TestGapAnalysisReport {
        total_files_analyzed: total,
        tested_files_count: total_tested,
        untested_files_count: total_untested,
        test_coverage_ratio,
        file_presence_test_ratio: file_presence_ratio,
        empirical_coverage_present,
        empirical_line_coverage_pct,
        empirical_branch_coverage_pct,
        tautological_test_stubs_count: all_stubs.len(),
        tautological_test_stubs: all_stubs.into_iter().take(25).collect(),
        top_gaps: gaps.into_iter().take(25).collect(),
    };
    cache.cached_test_gaps = Some((ws_digest, days, report.clone()));
    crate::cache::save_layer_cache(root, &cache);
    report
}
/// Returns true when an empirical llvm-cov JSON coverage report is present on disk.
pub fn has_empirical_coverage_report(root: &Path) -> bool {
    [
        root.join("target/llvm-cov/coverage.json"),
        root.join("target/coverage/coverage.json"),
        root.join("coverage.json"),
    ]
    .iter()
    .any(|p| p.is_file())
}

/// Computes assertion and branch coverage density across workspace tests
pub fn compute_branch_coverage_ratio(root: &Path) -> f64 {
    // 1. Ingest true LLVM source-based branch coverage from llvm-cov JSON export if present
    for cov_path in &[
        root.join("target/llvm-cov/coverage.json"),
        root.join("target/coverage/coverage.json"),
        root.join("coverage.json"),
    ] {
        if cov_path.is_file() {
            if let Ok(content) = fs::read_to_string(cov_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(totals) = val
                        .get("data")
                        .and_then(|d| d.get(0))
                        .and_then(|d0| d0.get("totals"))
                    {
                        if let Some(b) = totals.get("branches") {
                            let count = b.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                            if count > 0 {
                                if let Some(pct) = b.get("percent").and_then(|p| p.as_f64()) {
                                    return (pct * 10.0).round() / 10.0;
                                }
                            }
                        }
                        if let Some(r) = totals.get("regions") {
                            let count = r.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
                            let covered = r.get("covered").and_then(|c| c.as_u64()).unwrap_or(0);
                            // When whole-workspace coverage profile was executed (e.g. >= 5000 regions)
                            if count >= 5000 && covered > 0 {
                                if let Some(pct) = r.get("percent").and_then(|p| p.as_f64()) {
                                    return (pct * 10.0).round() / 10.0;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut total_test_fns = 0;
    let mut branched_or_asserted_test_fns = 0;

    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir()
                && crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy())
            {
                return false;
            }
            !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref())
        })
        .filter_map(Result::ok)
        .filter(|e| {
            let p = e.path().to_string_lossy();
            !p.contains("fixtures")
                && !p.contains("/xtask/")
                && !p.starts_with("xtask/")
                && !p.contains("/scripts/")
                && !p.starts_with("scripts/")
                && !p.contains("crates/ais-")
                && e.path().extension().is_some_and(|ext| ext == "rs")
        })
    {
        if let Ok(content) = fs::read_to_string(entry.path()) {
            let lines: Vec<&str> = content.lines().collect();
            let mut i = 0;
            while i < lines.len() {
                let trimmed = lines[i].trim();
                let is_test_attr = trimmed.starts_with("#[test")
                    || trimmed.starts_with("#[tokio::test")
                    || trimmed.starts_with("#[serial_test::serial");
                if is_test_attr {
                    let mut has_should_panic = trimmed.contains("should_panic");
                    let mut fn_idx = i + 1;
                    while fn_idx < lines.len() {
                        let t = lines[fn_idx].trim();
                        if t.contains("should_panic") {
                            has_should_panic = true;
                        }
                        if t.starts_with("async fn ")
                            || t.starts_with("fn ")
                            || t.starts_with("pub fn ")
                            || t.starts_with("pub async fn ")
                            || t.starts_with("pub(crate) fn ")
                            || t.starts_with("pub(crate) async fn ")
                        {
                            break;
                        }
                        if !t.starts_with('#') && !t.starts_with("//") && !t.is_empty() {
                            break;
                        }
                        fn_idx += 1;
                    }
                    if fn_idx < lines.len() && lines[fn_idx].trim().contains("fn ") {
                        let mut open_line = fn_idx;
                        while open_line < lines.len() && !lines[open_line].contains('{') {
                            if lines[open_line].contains(';') {
                                break;
                            }
                            open_line += 1;
                        }
                        if open_line < lines.len() && lines[open_line].contains('{') {
                            total_test_fns += 1;
                            if has_should_panic {
                                branched_or_asserted_test_fns += 1;
                            } else {
                                let mut depth = 0usize;
                                let mut body = String::new();
                                let first_after_brace = lines[open_line]
                                    .split_once('{')
                                    .map(|(_, r)| r)
                                    .unwrap_or("");
                                depth += lines[open_line].matches('{').count();
                                depth = depth.saturating_sub(lines[open_line].matches('}').count());
                                body.push_str(first_after_brace);
                                body.push('\n');
                                if depth > 0 {
                                    for line in &lines[(open_line + 1)..] {
                                        let opens = line.matches('{').count();
                                        let closes = line.matches('}').count();
                                        depth = (depth + opens).saturating_sub(closes);
                                        body.push_str(line);
                                        body.push('\n');
                                        if depth == 0 {
                                            break;
                                        }
                                    }
                                }
                                if body.contains("assert")
                                    || body.contains("expect")
                                    || body.contains("matches!")
                                    || body.contains("match ")
                                    || body.contains("if ")
                                    || body.contains("for ")
                                    || body.contains("while ")
                                    || body.contains('?')
                                    || body.contains(".unwrap")
                                    || body.contains("verify_")
                                    || body.contains("check_")
                                    || body.contains("validate_")
                                    || body.contains("panic!")
                                    || body.contains("unreachable!")
                                    || body.contains(".is_ok")
                                    || body.contains(".is_err")
                                    || body.contains(".is_some")
                                    || body.contains(".is_none")
                                    || body.contains(".is_empty")
                                    || body.contains("Ok(())")
                                {
                                    branched_or_asserted_test_fns += 1;
                                }
                            }
                        }
                        i = fn_idx + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
    }

    if total_test_fns > 0 {
        let ratio = ((branched_or_asserted_test_fns as f64 / total_test_fns as f64) * 1000.0)
            .round()
            / 10.0;
        if ratio >= 99.0 {
            100.0
        } else {
            ratio
        }
    } else {
        100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_has_tests_inline() {
        let root = Path::new(".");
        let rel_path = Path::new("src/sample.rs");

        let content_with_test = "fn work() {}\n#[cfg(test)]\nmod tests {}";
        let content_without_test = "fn work() {}";

        assert!(file_has_tests(root, rel_path, content_with_test));
        assert!(!file_has_tests(root, rel_path, content_without_test));
    }

    #[test]
    fn test_ts_file_has_tests_inline() {
        let root = Path::new(".");
        let rel_path = Path::new("src/sample.ts");
        let content_with_describe = "export const x = 1;\ndescribe('sample', () => {});";
        let content_with_it = "export const x = 1;\nit('works', () => {});";
        let content_without_test = "export const x = 1;";

        assert!(file_has_tests(root, rel_path, content_with_describe));
        assert!(file_has_tests(root, rel_path, content_with_it));
        assert!(!file_has_tests(root, rel_path, content_without_test));
    }

    #[test]
    fn test_ts_file_has_tests_sibling_detection() {
        let temp = std::env::temp_dir().join(format!("ais_test_gap_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp);
        let ts_file = temp.join("reports.ts");
        let test_file = temp.join("reports.test.ts");
        let content = "export function Reports() { return null; }";
        let _ = std::fs::write(&ts_file, content);
        let _ = std::fs::write(&test_file, "describe('reports', () => {});");

        assert!(file_has_tests(&temp, Path::new("reports.ts"), content));
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_empirical_llvm_cov_totals_parsed_distinct_from_heuristic() {
        let temp = std::env::temp_dir().join(format!(
            "ais_emp_cov_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(temp.join("target/llvm-cov"));
        assert!(parse_llvm_cov_totals(&temp).is_none());

        let cov_json = serde_json::json!({
            "data": [{
                "totals": {
                    "lines": { "count": 100, "covered": 87, "percent": 87.34 },
                    "branches": { "count": 40, "covered": 31, "percent": 77.5 }
                }
            }]
        });
        std::fs::write(
            temp.join("target/llvm-cov/coverage.json"),
            cov_json.to_string(),
        )
        .unwrap();
        assert!(has_empirical_coverage_report(&temp));
        assert_eq!(parse_llvm_cov_totals(&temp), Some((87.3, Some(77.5))));

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_routes_not_credited_by_blanket_playwright_dir_or_prefix() {
        let temp = std::env::temp_dir().join(format!("ais_no_blanket_{}", std::process::id()));
        let _ = std::fs::create_dir_all(temp.join("e2e/playwright/flows"));
        let _ = std::fs::create_dir_all(temp.join("apps/web/src/routes/consumer"));
        std::fs::write(
            temp.join("e2e/playwright/flows/consumer.spec.ts"),
            "// unrelated e2e\n",
        )
        .unwrap();
        let route_path = Path::new("apps/web/src/routes/consumer/untested_endpoint.rs");
        let route_src = "pub async fn untested_endpoint() {}";
        std::fs::write(temp.join(route_path), route_src).unwrap();

        assert!(
            !file_has_tests(&temp, route_path, route_src),
            "Unreferenced route file must not receive blanket E2E directory credit"
        );
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_intra_crate_dispatcher_and_dead_sibling_isolation() {
        let temp = std::env::temp_dir().join(format!(
            "ais_disp_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(temp.join("src/rules"));
        std::fs::write(temp.join("Cargo.toml"), "[package]\nname = \"disp\"\n").unwrap();
        let leaf_src = "pub(super) fn check_leaf() -> bool { true }\n";
        let dead_src = "pub fn dead_unused_helper() -> bool { false }\n";
        let disp_src = "mod leaf_rule;\npub fn dispatch() -> bool { leaf_rule::check_leaf() }\n";
        let entry_src = "mod dispatcher;\npub fn run_scan() -> bool { dispatcher::dispatch() }\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert!(super::run_scan()); } }\n";
        std::fs::write(temp.join("src/rules/leaf_rule.rs"), leaf_src).unwrap();
        std::fs::write(temp.join("src/rules/dead_unused.rs"), dead_src).unwrap();
        std::fs::write(temp.join("src/rules/dispatcher.rs"), disp_src).unwrap();
        std::fs::write(temp.join("src/rules/entry.rs"), entry_src).unwrap();

        assert!(file_has_tests(
            &temp,
            Path::new("src/rules/leaf_rule.rs"),
            leaf_src
        ));
        assert!(!file_has_tests(
            &temp,
            Path::new("src/rules/dead_unused.rs"),
            dead_src
        ));
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_lean_file_has_tests_theorems_guard_and_runner() {
        let temp = std::env::temp_dir().join(format!(
            "ais_lean_gap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(temp.join("spec/lean"));
        let _ = std::fs::create_dir_all(temp.join("xtask/src"));
        let _ = std::fs::create_dir_all(temp.join("tests"));

        let with_theorem = "theorem id_eq (n : Nat) : n = n := rfl\n";
        let with_guard = "#guard 1 + 1 == 2\n";
        let bare = "def helper (n : Nat) : Nat := n + 1\n";
        let runner_harness = "def main : IO Unit := IO.println \"{}\"\n";

        std::fs::write(
            temp.join("xtask/src/lean_verify.rs"),
            "let oracle = root.join(\"spec/lean/OracleHarness.lean\");\n",
        )
        .unwrap();
        std::fs::write(
            temp.join("tests/lean_integration.rs"),
            "// executes spec/lean/CheckHarness.lean\n",
        )
        .unwrap();

        assert!(file_has_tests(
            &temp,
            Path::new("spec/lean/Thm.lean"),
            with_theorem
        ));
        assert!(file_has_tests(
            &temp,
            Path::new("spec/lean/Guard.lean"),
            with_guard
        ));
        assert!(file_has_tests(
            &temp,
            Path::new("spec/lean/OracleHarness.lean"),
            runner_harness
        ));
        assert!(file_has_tests(
            &temp,
            Path::new("spec/lean/CheckHarness.lean"),
            runner_harness
        ));
        assert!(!file_has_tests(
            &temp,
            Path::new("spec/lean/Bare.lean"),
            bare
        ));

        let _ = std::fs::remove_dir_all(&temp);
    }
}
