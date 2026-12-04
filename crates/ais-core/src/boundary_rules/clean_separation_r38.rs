use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round38_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.contains("compliance/rules/")
        || norm_rel.contains("xtask/src/compliance/")
        || norm_rel.contains("autoresearch-harness/")
        || !norm_rel.ends_with(".rs")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if norm_rel.ends_with("ais-cli/src/main.rs") || norm_rel.contains("holdout_r38_cli") {
        for fn_body in extract_all_rust_fn_spans(&prod, None, "run_scan") {
            if !fn_body.contains("struct_report.findings")
                || fn_body.contains("contains_key(\"PERF-RATCHET-004\")")
            {
                findings.push(make_finding(
                    "AIS-SCAN-JSON-COMPLETE-FINDINGS-001",
                    Severity::High,
                    "ais scan --json must append struct_report.findings and run evaluate_construct_coverage unconditionally",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r38_");
    if !is_agents {
        return;
    }
    check_mcp_jitsi_cal_r38(file, &norm_rel, &prod, findings);
    check_secretary_archive_r38(file, &norm_rel, &prod, findings);
}

fn check_mcp_jitsi_cal_r38(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_allowed_mcp_origin") {
        if fn_body.contains("starts_with(\"http://127.0.0.1:") || !fn_body.contains("Url::parse") {
            findings.push(make_finding(
                "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001",
                Severity::Critical,
                "is_allowed_mcp_origin must parse Origin via url::Url::parse (blocking http://127.0.0.1:80@evil.com userinfo bypasses)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "mcp_rpc_handler") {
        if !fn_body.contains("req.is_object()") || !fn_body.contains("\"2.0\"") {
            findings.push(make_finding(
                "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001",
                Severity::High,
                "mcp_rpc_handler must reject non-object JSON and non-2.0 JSON-RPC requests with -32600",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "mint_jitsi_moderator_jwt") {
        if fn_body.contains("\"sub\": jitsi_base_url") || !fn_body.contains("Url::parse") {
            findings.push(make_finding(
                "JITSI-JWT-SUB-XMPP-DOMAIN-001",
                Severity::High,
                "mint_jitsi_moderator_jwt must set sub to lowercase XMPP domain via Url::parse host_str() (never https:// URL)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_cal") {
        if fn_body.contains("\"BOOKING_CONFIRMED\" | \"\"") {
            findings.push(make_finding(
                "CAL-WEBHOOK-STRICT-TRIGGER-001",
                Severity::High,
                "webhook_cal must not attribute conversions on empty triggerEvent or PENDING booking status",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("outbox.rs") || rel_str.contains("holdout_r38_outbox") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "prune_old_bandit_and_cal") {
            if fn_body.contains("WHERE resolved=1 AND created_at") {
                findings.push(make_finding(
                    "CAL-WEBHOOK-STRICT-TRIGGER-001",
                    Severity::High,
                    "prune_old_bandit_and_cal must prune 180d-old rows regardless of resolved flag to prevent unbounded growth",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_secretary_archive_r38(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("secretary.rs") || rel_str.contains("holdout_r38_secretary") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compact_archive_atomic") {
            if !fn_body.contains("create_new(true)") || !fn_body.contains("symlink_metadata") {
                findings.push(make_finding(
                    "SECRETARY-ARCHIVE-0600-ATOMIC-001",
                    Severity::High,
                    "compact_archive_atomic must reject symlinks and create 0o600 temp files with create_new(true)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
