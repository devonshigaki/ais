use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round34_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs")
        || rel_str.contains("compliance/rules/")
        || rel_str.contains("autoresearch-harness/")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_agents_r34_mcp(file, rel_str, &prod, pallets, findings);
    check_agents_r34_runtime(file, rel_str, &prod, pallets, findings);
    check_ais_r34(file, rel_str, &prod, findings);
}

fn check_agents_r34_mcp(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r34_");
    if !is_agents {
        return;
    }
    for fn_name in ["dispatch_tool", "dispatch_research_or_security_tool"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !fn_body.contains("parse_tool_args") || fn_body.contains("args[\"") {
                findings.push(make_finding(
                    "MCP-2025-TYPED-ARGS-001",
                    Severity::High,
                    "MCP tool dispatch must deserialize typed #[serde(deny_unknown_fields)] args via parse_tool_args",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "mcp_rpc_handler") {
        if !fn_body.contains("req.is_array()") || !fn_body.contains("invalid_mcp_params:") {
            findings.push(make_finding(
                "MCP-2025-NO-BATCH-001",
                Severity::High,
                "mcp_rpc_handler must reject JSON-RPC batch arrays (400 / -32600) and map invalid_mcp_params: to -32602",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_pagespeed_insights") {
        if !fn_body.contains("without_url()") {
            findings.push(make_finding(
                "REQWEST-ERR-NO-URL-LEAK-001",
                Severity::Critical,
                "fetch_pagespeed_insights must strip URL query API keys from reqwest errors via without_url()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_treasury_fiscal") {
        if !fn_body.contains("is_ascii_alphanumeric") {
            findings.push(make_finding(
                "MCP-OUTBOUND-URL-GUARD-001",
                Severity::High,
                "fetch_treasury_fiscal must restrict endpoint path characters to [A-Za-z0-9_/-]",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_posthog_hogql") {
        if !fn_body.contains("is_safe_public_https_url") {
            findings.push(make_finding(
                "MCP-OUTBOUND-URL-GUARD-001",
                Severity::High,
                "fetch_posthog_hogql must validate base_url via is_safe_public_https_url",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_agents_r34_runtime(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r34_");
    if !is_agents {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "resolve_pending_bandit_decisions") {
        if !fn_body.contains("cumulative_resolved") {
            findings.push(make_finding(
                "BANDIT-MONOTONIC-WATERMARK-001",
                Severity::High,
                "resolve_pending_bandit_decisions must maintain monotonic cumulative_resolved immune to 180d pruning",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "synthesize_and_composite_asset") {
        if (fn_body.contains("load_from_memory") || fn_body.contains("imageops::resize"))
            && !fn_body.contains("spawn_blocking")
        {
            findings.push(make_finding(
                "TOKIO-SPAWN-BLOCKING-IMAGE-001",
                Severity::Medium,
                "synthesize_and_composite_asset must offload CPU-heavy PNG resize/encode via tokio::task::spawn_blocking",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_protected_git_ref") {
        if !fn_body.contains("is_protected_branch") {
            findings.push(make_finding(
                "AGENT-LOOP-UNIFIED-BRANCH-GUARD-001",
                Severity::High,
                "agent-loop hooks must delegate to unified state::is_protected_branch",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "find_forbidden_command") {
        if !fn_body.contains("'('") || !fn_body.contains("\"--hard\"") {
            findings.push(make_finding(
                "AGENT-LOOP-UNIFIED-BRANCH-GUARD-001",
                Severity::High,
                "find_forbidden_command must split shell subshells '(' / ')' / '`' and block git reset --hard",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ais_r34(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (rel_str.ends_with("ais-core/src/mutation.rs") || rel_str.contains("holdout_r34_"))
        && prod.contains("analyze_mutation_coverage")
        && !prod.contains("is_outcomes_complete")
    {
        findings.push(make_finding(
            "MUTATION-PARTIAL-OUTCOMES-001",
            Severity::High,
            "analyze_mutation_coverage must verify outcomes.json completeness against mutants.json via is_outcomes_complete",
            file.to_path_buf(),
            1,
        ));
    }
}
