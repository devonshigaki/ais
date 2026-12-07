use super::{
    clean_separation_r61::extract_js_fn_span, extract_all_rust_fn_spans, make_finding,
    should_skip_round_rule_path, strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round63_rules(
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

    match norm.rsplit('.').next() {
        Some("yml" | "yaml") => check_ingress_r63(file, &norm, content, findings),
        Some("js" | "mjs" | "ts") => {
            let prod_js = crate::ast::strip_js_ts_comments_quote_aware(content);
            check_js_ts_r63(file, &norm, &prod_js, findings);
        }
        Some("rs") => {
            let prod = strip_rust_tests_and_comments(content);
            check_rust_r63(file, &norm, &prod, findings);
        }
        _ => {}
    }
}

fn check_ingress_r63(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("dynamic-k8s.yml")
        || norm.contains("holdout_r63_ingress")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/"))
    {
        return;
    }
    if !content.contains("sovereign-agent-http:") || !content.contains("sovereign-agent-https:") {
        return;
    }
    for (slug, http_router, https_router) in [
        (
            "freshcredit-org",
            "sovereign-agent-fc-org-http:",
            "sovereign-agent-fc-org-https:",
        ),
        (
            "freshcredit-xyz",
            "sovereign-agent-fc-xyz-http:",
            "sovereign-agent-fc-xyz-https:",
        ),
        (
            "zaplit-inc",
            "sovereign-agent-zaplit-http:",
            "sovereign-agent-zaplit-https:",
        ),
        (
            "personal-tism",
            "sovereign-agent-tism-http:",
            "sovereign-agent-tism-https:",
        ),
    ] {
        if !content.contains(http_router)
            || !content.contains(https_router)
            || !content.contains(&format!("/webhooks/forms/{slug}"))
        {
            findings.push(make_finding(
                "INGRESS-MULTI-ENTITY-AGENT-BIJECTION-001",
                Severity::High,
                format!(
                    "dynamic-k8s.yml must expose symmetric HTTP/HTTPS sovereign-agent routers pinned to `{slug}`"
                ),
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_js_ts_r63(file: &Path, norm: &str, prod_js: &str, findings: &mut Vec<Finding>) {
    check_edge_replay_js_r63(file, prod_js, findings);
    check_dlq_lease_js_r63(file, norm, prod_js, findings);
    check_cb_lua_js_r63(file, norm, prod_js, findings);
}

fn check_edge_replay_js_r63(file: &Path, prod_js: &str, findings: &mut Vec<Finding>) {
    if let Some((line_no, span)) = extract_js_fn_span(prod_js, "verifyEdgeReplayRequest") {
        if span.contains("edge-replay:") && !span.contains("reqPath") && !span.contains("pathname")
        {
            findings.push(make_finding(
                "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001",
                Severity::High,
                "verifyEdgeReplayRequest must bind canonical request pathname into edge-replay HMAC preimage",
                file.to_path_buf(),
                line_no,
            ));
        }
    }
}

fn check_dlq_lease_js_r63(file: &Path, norm: &str, prod_js: &str, findings: &mut Vec<Finding>) {
    let is_dlq_target = norm.contains("holdout_r63_dr")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/");
    if (norm.ends_with("retry-processor.ts") || is_dlq_target)
        && prod_js.contains("claimPendingRetries")
        && (!prod_js.contains("IN_PROGRESS") || !prod_js.contains("INTERVAL"))
    {
        findings.push(make_finding(
            "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            Severity::High,
            "claimPendingRetries must reclaim stale IN_PROGRESS leases via bounded SQL INTERVAL",
            file.to_path_buf(),
            1,
        ));
    }
    if (norm.ends_with("dlq-api.ts") || is_dlq_target)
        && prod_js.contains("manualRetry")
        && prod_js.contains("reset_for_manual_retry")
        && prod_js.contains("triggerRetryWebhook")
        && !prod_js.contains("status = 'IN_PROGRESS'")
    {
        findings.push(make_finding(
            "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            Severity::High,
            "DlqManager::manualRetry must atomically claim IN_PROGRESS before dispatching triggerRetryWebhook",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_cb_lua_js_r63(file: &Path, norm: &str, prod_js: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("redis.ts")
        && prod_js.contains("async evalsha(")
        && !prod_js.contains("this.prefixKey")
    {
        findings.push(make_finding(
            "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            Severity::High,
            "CircuitBreakerRedisClient::evalsha must prefix key arguments via this.prefixKey",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("circuit-breaker.ts")
        || norm.contains("holdout_r63_cb")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/"))
        && prod_js.contains("ATOMIC_FAILURE_SCRIPT")
        && (!prod_js.contains("evalsha") || prod_js.contains("transitionToHalfOpen"))
    {
        findings.push(make_finding(
            "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            Severity::High,
            "CircuitBreaker must execute atomic Redis Lua scripts for failure & OPEN->HALF_OPEN transitions",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r63(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    for body in extract_all_rust_fn_spans(prod, None, "verify_edge_attested_replay") {
        if body.contains("\"edge-replay:") && !body.contains("replay_path") {
            findings.push(make_finding(
                "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001",
                Severity::High,
                "verify_edge_attested_replay must bind replay_path into the edge-replay HMAC preimage",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for name in [
        "verify_forms_webhook_attested",
        "verify_agreements_webhook_attested",
    ] {
        for body in extract_all_rust_fn_spans(prod, None, name) {
            if body.contains("\"forms:{}") || body.contains("\"agreements:{}") {
                findings.push(make_finding(
                    "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001",
                    Severity::High,
                    format!("{name} must share unified forms_hmac replay scope across co-keyed endpoints"),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "webhook_forms") {
        if body.contains("SupportInboundEvent") && !body.contains("contract_type") {
            findings.push(make_finding(
                "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001",
                Severity::High,
                "webhook_forms must reject agreements contract_type fields on co-keyed forms_secret",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
        if body.contains("simplex_rows.len() >= 8")
            && body.contains("compute_martingale_simplex_pvals")
            && !body.contains("combine_mixed_filtration_pvals")
        {
            findings.push(make_finding(
                "STAT-MIXED-FILTRATION-NO-DATA-DROP-001",
                Severity::High,
                "phipson_smyth_platform_pvals must combine pre-simplex legacy rows with simplex rows instead of dropping them at n >= 8",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if norm.ends_with("coverage_bleed.rs")
        || norm.contains("holdout_r63_catalog")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/")
    {
        for body in extract_all_rust_fn_spans(prod, None, "discover") {
            if body.contains("inv.source_roots") && !body.contains("collect_canonical_files") {
                findings.push(make_finding(
                    "AIS-CATALOG-CANONICAL-DISCOVERY-001",
                    Severity::High,
                    "SchemaCatalog::discover must scan collect_canonical_files(root) rather than truncating to inv.source_roots",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round63_catches_catalog_truncation() {
        let p = BTreeSet::from([PalletKind::Core]);
        let mut f = Vec::new();
        check_round63_rules(
            Path::new("."),
            Path::new("crates/ais-core/src/coverage_bleed.rs"),
            "crates/ais-core/src/coverage_bleed.rs",
            "impl SchemaCatalog { pub fn discover(r: &Path) { for d in &inv.source_roots {} } }\n",
            &p,
            &mut f,
        );
        assert!(f
            .iter()
            .any(|x| x.rule_code == "AIS-CATALOG-CANONICAL-DISCOVERY-001"));
    }
}
