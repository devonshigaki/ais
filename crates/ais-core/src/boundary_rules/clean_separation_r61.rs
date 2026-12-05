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

fn check_edge_worker_r61(file: &Path, prod_js: &str, findings: &mut Vec<Finding>) {
    if let Some(idx) = prod_js.find("function isValidWebhookTarget") {
        let rest = &prod_js[idx..];
        let end = rest[1..]
            .find("\nfunction ")
            .or_else(|| rest[1..].find("\nasync function "))
            .map(|p| p + 1)
            .unwrap_or(rest.len());
        let span = &rest[..end];
        if span.contains("freshcredit.com")
            && (!span.contains("zaplit.com") || !span.contains("tism.ing"))
        {
            let line_no = prod_js[..idx].lines().count().max(1);
            findings.push(make_finding(
                "EDGE-MULTI-ENTITY-WEBHOOK-PARITY-001",
                Severity::High,
                "isValidWebhookTarget must admit all Sovereign entity domains (freshcredit.{com,org,xyz}, zaplit.{com,org}, tism.ing)",
                file.to_path_buf(),
                line_no,
            ));
        }
    }
    if let Some(idx) = prod_js.find("function handleIndependentEntityFetch") {
        let rest = &prod_js[idx..];
        let end = rest[1..]
            .find("\nfunction ")
            .or_else(|| rest[1..].find("\nasync function "))
            .map(|p| p + 1)
            .unwrap_or(rest.len());
        let span = &rest[..end];
        if !span.contains("isWebhookRoute") || !span.contains("bufferWebhookToDo") {
            let line_no = prod_js[..idx].lines().count().max(1);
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
