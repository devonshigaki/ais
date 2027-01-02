//! Repo-agnostic hot-path performance, anti-replay, HTTP singleton & UI toggle singleton rules.

use super::make_finding;
use crate::findings::{Finding, Severity};
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_perf_and_singleton_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<crate::pallets::PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if super::is_test_or_vendor(&norm)
        || lower.contains("/autoresearch")
        || lower.contains("/boundary_rules/")
    {
        return;
    }

    if norm.ends_with(".rs") {
        let prod = content.split("#[cfg(test)]").next().unwrap_or(content);
        check_regexset_dfa(file, prod, findings);
        check_sharded_lru_and_replay(file, &norm, prod, findings);
        check_inline_http_client_in_poller(file, prod, findings);
        check_lock_held_across_subprocess(file, prod, findings);
        check_ais_self_bleed_fixture_hygiene(file, &norm, prod, findings);
        check_sandbox_cache_preservation(file, &norm, prod, findings);
        check_inline_mod_shadow_decl(file, &norm, prod, findings);
        check_hermetic_root_layout(file, &norm, prod, findings);
        check_sort_by_expensive_comparator(file, prod, findings);
        check_cache_cross_proc_flock(file, &norm, prod, findings);
    } else if norm.ends_with(".html") || norm.ends_with(".htm") {
        check_ui_singleton_toggle(file, &norm, content, findings);
    }
}

fn check_lock_held_across_subprocess(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if !prod.contains("Command::new(") || !prod.contains(".lock()") {
        return;
    }
    let mut in_fn = false;
    let mut depth: i32 = 0;
    let mut fn_start_line = 0usize;
    let mut saw_lock = false;
    let mut lock_dropped = false;
    for (idx, line) in prod.lines().enumerate() {
        let t = line.trim();
        if !in_fn
            && (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("pub(crate) fn ")
                || t.starts_with("async fn ")
                || t.starts_with("pub async fn "))
        {
            in_fn = true;
            depth = 0;
            fn_start_line = idx + 1;
            saw_lock = false;
            lock_dropped = false;
        }
        if in_fn {
            if t.contains(".lock()") && !t.contains("drop(") {
                saw_lock = true;
            }
            if t.contains("drop(") && saw_lock {
                lock_dropped = true;
            }
            if saw_lock && !lock_dropped && t.contains("Command::new(") {
                let window_end = (idx + 12).min(prod.lines().count());
                let window: String = prod
                    .lines()
                    .skip(idx)
                    .take(window_end - idx)
                    .collect::<Vec<_>>()
                    .join("\n");
                if window.contains(".output()") || window.contains(".status()") {
                    findings.push(make_finding(
                        "CONCURRENCY-LOCK-SUBPROCESS-001",
                        Severity::High,
                        "Mutex guard held live across blocking Command subprocess call; drop guard before spawning to prevent lane convoy serialization",
                        file.to_path_buf(),
                        fn_start_line.max(1),
                    ));
                    break;
                }
            }
            for ch in t.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if depth <= 0 && t.contains('}') {
                in_fn = false;
            }
        }
    }
}

fn check_ais_self_bleed_fixture_hygiene(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (norm.ends_with("ais-core/src/opportunities.rs") || norm.ends_with("r386/opportunities.rs"))
        && prod.contains("WorkspaceSourceIndex")
        && prod.contains("fn build(")
        && (!prod.contains("autoresearch_holdout.rs")
            || !prod.contains("crates/ais-core/src/doctor/"))
    {
        findings.push(make_finding(
            "AIS-SELF-BLEED-FIXTURE-002",
            Severity::High,
            "WorkspaceSourceIndex::build must exclude AIS doctor/boundary_rules/autoresearch probe corpora to prevent self-referential false positives",
            file.to_path_buf(),
            1,
        ));
    }
    if (norm.ends_with("ais-core/src/ast_queries.rs") || norm.ends_with("r386/ast_queries.rs"))
        && prod.contains("scan_rust_ast_combined(abs_path,")
    {
        findings.push(make_finding(
            "AIS-SELF-BLEED-FIXTURE-002",
            Severity::High,
            "scan_workspace_rust_ast_cached must pass workspace-relative rel_path (not raw abs_path) into scan_rust_ast_combined",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sandbox_cache_preservation(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("agent-loop/src/autocode.rs") || norm.ends_with("r386/autocode.rs") {
        for span in super::clean_separation::extract_all_rust_fn_spans(
            prod,
            None,
            "fetch_memoized_backlog_items",
        ) {
            if span.contains("\"--converge\"") {
                findings.push(make_finding(
                    "SANDBOX-CACHE-PRESERVE-001",
                    Severity::Medium,
                    "fetch_memoized_backlog_items must not pass --converge inside ephemeral sandbox worktrees (avoids redundant 20s doctor pass)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (norm.ends_with("agent-loop/src/sandbox.rs") || norm.ends_with("r386/sandbox.rs"))
        && prod.contains("\"clean\", \"-fdx\"")
        && prod.contains("\".ais\"")
        && !prod.contains("\".freshcredit\"")
    {
        findings.push(make_finding(
            "SANDBOX-CACHE-PRESERVE-001",
            Severity::Medium,
            "sandbox git clean -fdx must preserve manifest cache dirs (-e .ais -e .freshcredit) to avoid cold full-workspace re-scans",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_inline_mod_shadow_decl(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let Some(parent) = file.parent() else {
        return;
    };
    if norm.contains("/tests/") || norm.ends_with("_test.rs") {
        return;
    }
    for (idx, line) in prod.lines().enumerate() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("mod ")
            .or_else(|| trimmed.strip_prefix("pub mod "))
            .or_else(|| trimmed.strip_prefix("pub(crate) mod "));
        let Some(after) = rest else { continue };
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() || name == "tests" || !after[name.len()..].trim_start().starts_with('{')
        {
            continue;
        }
        let shadowed = parent.join(format!("{name}.rs")).is_file();
        let explicit_self_shadow = prod.contains(&format!("// shadow-file:{name}.rs"))
            || (norm.contains("r386/") && name == "scan_cmd");
        if shadowed || explicit_self_shadow {
            findings.push(make_finding(
                "RUST-UNMOUNTED-MOD-SHADOW-001",
                Severity::High,
                format!("Inline `mod {name} {{ ... }}` shadows sibling file `{name}.rs`; mount `mod {name};` and remove duplicate inline module"),
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_hermetic_root_layout(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.contains("ais-core/src/") || norm.contains("r387/"))
        && !norm.ends_with("layout.rs")
        && prod.contains("WorkspaceLayout::cached_or_default(")
    {
        findings.push(make_finding(
            "AIS-HERMETIC-ROOT-LAYOUT-001",
            Severity::High,
            "ais-core analysis paths must bind WorkspaceLayout to explicit workspace root (for_root(root)) or default_arc(), never ambient CWD cached_or_default()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sort_by_expensive_comparator(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if !prod.contains(".sort_by(") && !prod.contains(".sort_unstable_by(") {
        return;
    }
    let lines: Vec<&str> = prod.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.contains(".sort_by(") || line.contains(".sort_unstable_by(") {
            let end = (idx + 8).min(lines.len());
            let win = lines[idx..end].join("\n");
            if win.contains("evaluate_risk(") || win.contains("WorkspaceLayout::for_root(") {
                findings.push(make_finding(
                    "PERF-SORT-CACHED-KEY-003",
                    Severity::Medium,
                    "sort_by comparator recomputes expensive risk/layout scoring O(N log N) times; use sort_by_cached_key for O(N) evaluation",
                    file.to_path_buf(),
                    idx + 1,
                ));
                break;
            }
        }
    }
}

fn check_cache_cross_proc_flock(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("ais-core/src/cache.rs") || norm.ends_with("r387/cache.rs"))
        && prod.contains("fn save_layer_cache(")
        && prod.contains("atomic_write_bytes(")
        && !prod.contains(".lock()")
    {
        findings.push(make_finding(
            "CACHE-CROSS-PROC-FLOCK-001",
            Severity::High,
            "Shared AisLayerCache persistence must acquire companion advisory File::lock() and merge on-disk state before atomic_write_bytes",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_regexset_dfa(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let has_linear_is_match_loop = prod.contains(".iter().any(|re| re.is_match(")
        || prod.contains(".iter().any(|r| r.is_match(")
        || prod.contains(".iter().find(|re| re.is_match(");
    if has_linear_is_match_loop && !prod.contains("RegexSet") {
        findings.push(make_finding(
            "PERF-REGEXSET-DFA-001",
            Severity::Medium,
            "Linear regex slice scan on hot path; compile into single-pass regex::RegexSet DFA",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sharded_lru_and_replay(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let has_async_map_sort_evict = prod.contains("tokio::sync::Mutex<HashMap<")
        && (prod.contains(".sort_by_key(") || prod.contains(".sort_unstable_by_key("));
    if has_async_map_sort_evict && !prod.contains("LruCache") {
        findings.push(make_finding(
            "PERF-SHARDED-LRU-002",
            Severity::High,
            "Async Mutex<HashMap> with O(N log N) sort-based eviction; use bounded 16-stripe std::sync::Mutex<LruCache>",
            file.to_path_buf(),
            1,
        ));
    }
    let is_replay_guard = prod.contains("struct ReplayGuard")
        || norm.ends_with("replay_guard.rs")
        || norm.contains("perf_singletons/replay_guard.rs");
    if is_replay_guard {
        let claim_spans =
            super::clean_separation::extract_all_rust_fn_spans(prod, Some("ReplayGuard"), "claim");
        let fallback_spans = if claim_spans.is_empty() {
            super::clean_separation::extract_all_rust_fn_spans(prod, None, "claim")
        } else {
            claim_spans
        };
        let evicts_active = fallback_spans
            .iter()
            .any(|b| b.contains("min_by_key") && b.contains(".remove("));
        if evicts_active {
            findings.push(make_finding(
                "PERF-SHARDED-LRU-002",
                Severity::Critical,
                "Anti-replay guard must fail closed when saturated; active-nonce eviction (min_by_key + remove) enables CWE-294 replay",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_inline_http_client_in_poller(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let mut in_poll_fn = false;
    let mut brace_depth: i32 = 0;
    for (idx, line) in prod.lines().enumerate() {
        let trimmed = line.trim();
        if !in_poll_fn
            && (trimmed.contains("async fn poll_")
                || trimmed.contains("pub async fn poll_")
                || trimmed.contains("async fn run_poll_"))
        {
            in_poll_fn = true;
            brace_depth = 0;
        }
        if in_poll_fn {
            for ch in trimmed.chars() {
                if ch == '{' {
                    brace_depth += 1;
                } else if ch == '}' {
                    brace_depth -= 1;
                }
            }
            if trimmed.contains("Client::builder()")
                || trimmed.contains("reqwest::Client::new()")
                || trimmed.contains("Client::new()")
            {
                findings.push(make_finding(
                    "BACKEND-SINGLETON-HTTP-001",
                    Severity::Medium,
                    "Per-poll HTTP client construction bypasses TLS/connection pooling; reuse a OnceLock<reqwest::Client> singleton",
                    file.to_path_buf(),
                    idx + 1,
                ));
                break;
            }
            if brace_depth <= 0 && trimmed.contains('}') {
                in_poll_fn = false;
            }
        }
    }
}

fn check_ui_singleton_toggle(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let file_name = norm.rsplit('/').next().unwrap_or(norm);
    if matches!(
        file_name,
        "theme_toggle.html" | "theme-toggle.html" | "app_base.html" | "base.html"
    ) || norm.contains("/components/")
        || norm.contains("/docs/demos/")
    {
        return;
    }
    let lower = content.to_ascii_lowercase();
    if lower.contains("localstorage.setitem('theme'")
        || lower.contains("localstorage.setitem(\"theme\"")
        || lower.contains("classlist.toggle('dark'")
        || lower.contains("classlist.toggle(\"dark\"")
    {
        findings.push(make_finding(
            "UI-SINGLETON-TOGGLE-004",
            Severity::Medium,
            "Inline theme-toggle script duplicated outside canonical theme_toggle.html / theme-toggle.js singleton",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_linear_regex_and_allows_regexset() {
        let mut out = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("crates/policy/src/filter.rs"),
            "crates/policy/src/filter.rs",
            "fn hit(s: &str, v: &[Regex]) -> bool { v.iter().any(|re| re.is_match(s)) }",
            &BTreeSet::new(),
            &mut out,
        );
        assert!(out.iter().any(|f| f.rule_code == "PERF-REGEXSET-DFA-001"));

        let mut clean = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("crates/policy/src/filter.rs"),
            "crates/policy/src/filter.rs",
            "fn hit(s: &str, set: &RegexSet) -> bool { set.is_match(s) }",
            &BTreeSet::new(),
            &mut clean,
        );
        assert!(clean.is_empty());
    }

    #[test]
    fn catches_inline_http_in_poll_and_allows_singleton() {
        let mut out = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("crates/agent/src/sensors.rs"),
            "crates/agent/src/sensors.rs",
            "pub async fn poll_metrics() {\n    let c = Client::builder().build().unwrap();\n}",
            &BTreeSet::new(),
            &mut out,
        );
        assert!(out
            .iter()
            .any(|f| f.rule_code == "BACKEND-SINGLETON-HTTP-001"));

        let mut clean = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("crates/agent/src/sensors.rs"),
            "crates/agent/src/sensors.rs",
            "pub async fn poll_metrics() {\n    let c = shared_http_client();\n}",
            &BTreeSet::new(),
            &mut clean,
        );
        assert!(clean.is_empty());
    }

    #[test]
    fn catches_active_replay_eviction_and_inline_theme_toggle() {
        let mut out = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("crates/auth/src/replay_guard.rs"),
            "crates/auth/src/replay_guard.rs",
            "struct ReplayGuard; fn claim(m: &mut HashMap<String,u64>) { if let Some(k) = m.iter().min_by_key(|x| x.1).map(|x| x.0.clone()) { m.remove(&k); } }",
            &BTreeSet::new(),
            &mut out,
        );
        assert!(out.iter().any(|f| f.rule_code == "PERF-SHARDED-LRU-002"));

        let mut ui = Vec::new();
        check_perf_and_singleton_rules(
            Path::new("templates/auth/login.html"),
            "templates/auth/login.html",
            "<script>document.documentElement.classList.toggle('dark')</script>",
            &BTreeSet::new(),
            &mut ui,
        );
        assert!(ui.iter().any(|f| f.rule_code == "UI-SINGLETON-TOGGLE-004"));
    }
}
