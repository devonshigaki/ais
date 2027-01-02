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
    } else if norm.ends_with(".html") || norm.ends_with(".htm") {
        check_ui_singleton_toggle(file, &norm, content, findings);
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
