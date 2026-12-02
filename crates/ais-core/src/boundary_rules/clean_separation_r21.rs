use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_containing, make_finding,
    strip_rust_line_comments_quote_aware, ts_calls_fn,
};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round21_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        check_web_next_after_request_scope(file, rel_str, content, findings);
        return;
    }
    if !rel_str.ends_with(".rs")
        || rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_dp_cross_surface_err_oracle_and_legacy_floor(file, &prod, findings);
    check_bypass_default_failclosed(file, &prod, findings);
    check_bypass_validation_totality(file, &prod, findings);
    check_http_bounded_body_adapter(file, rel_str, &prod, findings);
}

fn check_dp_cross_surface_err_oracle_and_legacy_floor(
    file: &Path,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_containing(prod, "compose_with_pure_dp") {
        let leaks_spend = fn_body.contains("fl_eps=")
            || fn_body.contains("score_eps=")
            || fn_body.contains("olap_eps=")
            || fn_body.contains("composed=")
            || fn_body.contains("composed {:.4}")
            || fn_body.contains("composed {:.2}");
        if leaks_spend {
            findings.push(make_finding(
                "DP-CROSS-SURFACE-ERR-ORACLE-002",
                Severity::Critical,
                "Cross-surface DP exhaustion errors must be constant strings without interpolating per-surface spend",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_containing(prod, "Privacy budget exhausted") {
        if fn_body.contains("StatusCode::TOO_MANY_REQUESTS")
            && fn_body.contains("(StatusCode::TOO_MANY_REQUESTS, err_str)")
        {
            findings.push(make_finding(
                "DP-CROSS-SURFACE-ERR-ORACLE-002",
                Severity::Critical,
                "HTTP 429 Privacy budget exhausted handlers must emit a constant string instead of raw err_str",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "decode_score_row") {
        if !fn_body.contains("default_score_odometer_for_rounds") {
            findings.push(make_finding(
                "DP-CROSS-SURFACE-ERR-ORACLE-002",
                Severity::Critical,
                "decode_score_row must reconstruct legacy rounds > 0 rows via default_score_odometer_for_rounds",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn rust_node_has_bypass_unwrap_or_true(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if node.kind() == "call_expression" {
        let is_unwrap_or = node.child_by_field_name("function").and_then(|f| {
            if f.kind() == "field_expression" {
                f.child_by_field_name("field")
                    .and_then(|fld| fld.utf8_text(bytes).ok())
            } else {
                None
            }
        }) == Some("unwrap_or");
        let is_true_arg = node
            .child_by_field_name("arguments")
            .and_then(|a| a.utf8_text(bytes).ok())
            .is_some_and(|txt| txt.trim() == "(true)");
        if is_unwrap_or && is_true_arg {
            if let Ok(call_txt) = node.utf8_text(bytes) {
                if call_txt.contains("BYPASS") || call_txt.contains("VERIFICATION_DISABLED") {
                    return true;
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if rust_node_has_bypass_unwrap_or_true(child, bytes) {
            return true;
        }
    }
    false
}

fn has_bypass_unwrap_or_true_cst(prod: &str) -> bool {
    if !prod.contains("unwrap_or(true)")
        || (!prod.contains("BYPASS") && !prod.contains("VERIFICATION_DISABLED"))
    {
        return false;
    }
    thread_local! {
        static RUST_BYPASS_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
            const { std::cell::RefCell::new(None) };
    }
    RUST_BYPASS_PARSER.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let mut p = tree_sitter::Parser::new();
            if p.set_language(&tree_sitter_rust::language()).is_err() {
                return false;
            }
            *slot = Some(p);
        }
        let Some(parser) = slot.as_mut() else {
            return false;
        };
        let Some(tree) = parser.parse(prod, None) else {
            return false;
        };
        rust_node_has_bypass_unwrap_or_true(tree.root_node(), prod.as_bytes())
    })
}

fn check_bypass_default_failclosed(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if has_bypass_unwrap_or_true_cst(prod) {
        findings.push(make_finding(
            "SEC-BYPASS-DEFAULT-FAILCLOSED-001",
            Severity::Critical,
            "Bypass/verification-disable env vars must never default to unwrap_or(true)",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, Some("AgentIdConfig"), "default") {
        if !fn_body.contains("is_hosted()") || fn_body.contains("unwrap_or(true)") {
            findings.push(make_finding(
                "SEC-BYPASS-DEFAULT-FAILCLOSED-001",
                Severity::Critical,
                "AgentIdConfig::default must fail closed (!is_hosted() && explicit opt-in) with no unwrap_or(true)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, Some("ReveryDemoProvider"), "enabled") {
        if !fn_body.contains("is_production()") {
            findings.push(make_finding(
                "SEC-BYPASS-DEFAULT-FAILCLOSED-001",
                Severity::Critical,
                "DemoDataProvider::enabled must gate on !Environment::detect().is_production()",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_bypass_validation_totality(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let has_val = !extract_all_rust_fn_spans(prod, None, "validate_production_safety").is_empty()
        || !extract_all_rust_fn_spans(prod, None, "check_bypass_flags").is_empty();
    if !has_val {
        return;
    }
    let required_flags = [
        "ENTRA_AGENT_ID_LOCAL_BYPASS",
        "STRIPE_WEBHOOK_VERIFICATION_DISABLED",
        "BOLT_WEBHOOK_VERIFICATION_DISABLED",
        "TREMENDOUS_WEBHOOK_VERIFICATION_DISABLED",
        "REVERY_DEMO_BYPASS",
        "DEMO_AUTH_BYPASS_ENABLED",
    ];
    if required_flags.iter().any(|flag| !prod.contains(flag)) {
        findings.push(make_finding(
            "SEC-BYPASS-VALIDATION-TOTALITY-001",
            Severity::High,
            "Startup AppConfig validation must register all webhook-disable, agent-ID, and demo bypass env flags",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_web_next_after_request_scope(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_tsx = rel_str.ends_with(".tsx");
    let imports_after = (content.contains("from \"next/server\"")
        || content.contains("from 'next/server'"))
        && content.contains("after");
    if !imports_after || !ts_calls_fn(content, is_tsx, "after") {
        return;
    }
    if ts_calls_fn(content, is_tsx, "fetch")
        && (!content.contains("@next/request-context")
            || !content.contains("waitUntil")
            || !content.contains("AbortSignal.timeout"))
    {
        findings.push(make_finding(
            "WEB-NEXT-AFTER-REQUEST-SCOPE-001",
            Severity::High,
            "Next.js after() dispatchers must guard @next/request-context waitUntil scope and bound fetch with AbortSignal.timeout",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_http_bounded_body_adapter(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("http-client/src/lib.rs") {
        return;
    }
    for fn_body in extract_all_rust_fn_spans_containing(prod, ".chunk().await") {
        if fn_body.contains("while let Some(")
            && fn_body.contains(".chunk().await")
            && !fn_body.contains("max_bytes")
            && !fn_body.contains("saturating_add(")
        {
            findings.push(make_finding(
                "HTTP-BOUNDED-BODY-ADAPTER-002",
                Severity::High,
                "HTTP response body reads must use canonical read_bounded_bytes instead of unbounded while-let chunk().await loops",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
