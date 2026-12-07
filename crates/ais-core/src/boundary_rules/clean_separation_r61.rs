use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round61_rules(
    _root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) || norm.contains(".ais/") {
        return;
    }

    if norm.ends_with(".js") || norm.ends_with(".mjs") || norm.ends_with(".ts") {
        let prod_js = crate::ast::strip_js_ts_comments_quote_aware(content);
        check_edge_worker_r61(file, &prod_js, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_mcp_hogql_and_ssrf_r61(file, &prod, findings);
    check_stripe_currency_pagination_r61(file, &prod, findings);
    check_coverage_bleed_symbols_r61(file, &norm, &prod, findings);
}

fn check_mcp_hogql_and_ssrf_r61(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for body in extract_all_rust_fn_spans(prod, None, "is_readonly_hogql") {
        if body.contains("\"INSERT \"")
            || body.contains("\"DROP \"")
            || !body.contains("URLCLUSTER")
            || !body.contains("in_single_quote")
        {
            findings.push(make_finding(
                "MCP-HOGQL-TABLE-FN-AND-LEX-001",
                Severity::High,
                "is_readonly_hogql must use comment/quote-aware tokenization and block ClickHouse external table functions",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for name in ["fetch_pagespeed_insights", "fetch_treasury_watch_balances"] {
        for body in extract_all_rust_fn_spans(prod, None, name) {
            if !body.contains("is_safe_public_https_url") {
                findings.push(make_finding(
                    "MCP-HOGQL-TABLE-FN-AND-LEX-001",
                    Severity::High,
                    format!("{name} must enforce is_safe_public_https_url at outbound sink"),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_stripe_currency_pagination_r61(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for body in extract_all_rust_fn_spans(prod, None, "summarize_stripe_subscriptions") {
        if body.contains("amt * 4")
            || body.contains("(amt * 4)")
            || !body.contains("[\"status\"]")
            || !body.contains("currency")
        {
            findings.push(make_finding(
                "STRIPE-CURRENCY-STATUS-PAGINATION-001",
                Severity::High,
                "summarize_stripe_subscriptions must filter status/currency and scale weekly MRR by 52/12",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "fetch_stripe_summary") {
        if !body.contains("fetch_stripe_summary_with_base")
            && (!body.contains("currency")
                || (!body.contains("has_more") && !body.contains("fetch_stripe_paginated_list")))
        {
            findings.push(make_finding(
                "STRIPE-CURRENCY-STATUS-PAGINATION-001",
                Severity::High,
                "fetch_stripe_summary must separate non-USD buckets and paginate via has_more",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

pub(super) fn extract_js_fn_span<'a>(src: &'a str, fn_name: &str) -> Option<(usize, &'a str)> {
    let patterns = [
        format!("function {fn_name}("),
        format!("function {fn_name} ("),
        format!("const {fn_name} ="),
        format!("let {fn_name} ="),
    ];
    let idx = patterns.iter().filter_map(|p| src.find(p.as_str())).min()?;
    let rest = &src[idx..];
    let open_rel = rest.find('{')?;
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_tick = false;
    let mut escaped = false;
    for (off, ch) in rest[open_rel..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if (in_single || in_double || in_tick) && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && !in_tick && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && !in_tick && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && ch == '`' {
            in_tick = !in_tick;
            continue;
        }
        if in_single || in_double || in_tick {
            continue;
        }
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                let line_no = src[..idx].lines().count().max(1);
                return Some((line_no, &rest[..=open_rel + off]));
            }
        }
    }
    let line_no = src[..idx].lines().count().max(1);
    Some((line_no, rest))
}

fn check_edge_worker_r61(file: &Path, prod_js: &str, findings: &mut Vec<Finding>) {
    if let Some((line_no, span)) = extract_js_fn_span(prod_js, "isValidWebhookTarget") {
        if span.contains("freshcredit.com")
            && (!span.contains("zaplit.com") || !span.contains("tism.ing"))
        {
            findings.push(make_finding(
                "EDGE-MULTI-ENTITY-WEBHOOK-PARITY-001",
                Severity::High,
                "isValidWebhookTarget must admit all Sovereign entity domains (freshcredit.{com,org,xyz}, zaplit.{com,org}, tism.ing)",
                file.to_path_buf(),
                line_no,
            ));
        }
    }
    if let Some((line_no, span)) = extract_js_fn_span(prod_js, "handleIndependentEntityFetch") {
        if !span.contains("isWebhookRoute") || !span.contains("bufferWebhookToDo") {
            findings.push(make_finding(
                "EDGE-MULTI-ENTITY-WEBHOOK-PARITY-001",
                Severity::High,
                "handleIndependentEntityFetch must buffer /webhooks/* to Durable Object on origin outage instead of dropping with 503",
                file.to_path_buf(),
                line_no,
            ));
        }
    }
}

fn check_coverage_bleed_symbols_r61(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(norm.ends_with("coverage_bleed.rs")
        || norm.contains("holdout_r61_bleed")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "evaluate_construct_coverage") {
        if body.contains("_sym_findings") || !body.contains("untested_symbol_samples") {
            findings.push(make_finding(
                "AIS-COVERAGE-BLEED-SYMBOL-SAMPLES-001",
                Severity::Medium,
                "evaluate_construct_coverage must surface untested symbol samples instead of discarding _sym_findings",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round61_catches_hogql_and_edge_regressions() {
        let p = BTreeSet::from([PalletKind::Core]);
        let mut f = Vec::new();
        check_round61_rules(
            Path::new("."),
            Path::new("crates/agent-mcp/src/crm_analytics.rs"),
            "crates/agent-mcp/src/crm_analytics.rs",
            "pub fn is_readonly_hogql(q: &str) -> bool { !q.contains(\"DROP \") }\n",
            &p,
            &mut f,
        );
        assert!(f
            .iter()
            .any(|x| x.rule_code == "MCP-HOGQL-TABLE-FN-AND-LEX-001"));
    }
}
