use super::{make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::collections::HashSet;
use std::path::Path;

pub(super) fn check_round17_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if rel_str.ends_with(".rs") {
        if rel_str.contains("xtask/src/compliance/")
            || rel_str.contains("crates/autoresearch-harness/")
        {
            return;
        }
        let prod = strip_rust_line_comments_quote_aware(content);
        check_dp_cross_surface_sybil_preflight(file, &prod, findings);
        check_dp_explicit_cohort_reduction(file, &prod, findings);
        check_plaid_verifier_unified_002(file, rel_str, &prod, findings);
        check_health_build_sha_attestation(file, rel_str, &prod, findings);
        return;
    }
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        check_web_form_and_agreements_r17(file, rel_str, content, findings);
        check_twenty_object_schema_parity(file, rel_str, content, findings);
        return;
    }
    check_k8s_entity_namespace_isolation(file, rel_str, content, findings);
}

fn check_dp_cross_surface_sybil_preflight(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("resolve_canonical_subjects_tx") {
        let before_commit = prod
            .split("commit_durable_budget_tx")
            .next()
            .unwrap_or(prod);
        let leaks = prod.contains("Canonical cohort size {}")
            || prod.contains("for tenant {did}")
            || prod.contains("for tenant {clean_did}");
        if before_commit.contains("canon_cohort.len() < min_canonical_k") || leaks {
            findings.push(make_finding(
                "DP-CROSS-SURFACE-SYBIL-PREFLIGHT-001",
                Severity::Critical,
                "OLAP budget ledger must commit debit before k-anonymity rejection and redact canonical DIDs/spends",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if prod.contains("fn validate_tenant_budget_cap(")
        && (prod.contains("for tenant '{canon}'") || prod.contains("Current spent: {current_spent"))
    {
        findings.push(make_finding(
            "DP-CROSS-SURFACE-SYBIL-PREFLIGHT-001",
            Severity::Critical,
            "MCP validate_tenant_budget_cap must redact canonical user_id and per-tenant spend from errors",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("canonical_cohort_count") && prod.contains("reserve_privacy_budget") {
        let pre_idx = prod.find("reserve_privacy_budget_no_query_increment_with_preflight");
        let canon_idx = prod.find(".canonical_cohort_count(");
        if !matches!((pre_idx, canon_idx), (Some(p), Some(c)) if p < c) {
            findings.push(make_finding(
                "DP-CROSS-SURFACE-SYBIL-PREFLIGHT-001",
                Severity::Critical,
                "MCP dataplane must preflight and debit threshold epsilon before canonical_cohort_count",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_dp_explicit_cohort_reduction(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if let Some(sec) = prod.split("fn split_olap_dp_epsilons(").nth(1) {
        let body: String = sec.chars().take(400).collect();
        if !body.contains("split_dp_epsilons_nanos") || body.contains("(eps * 0.20).max(1e-6)") {
            findings.push(make_finding(
                "DP-EXPLICIT-COHORT-REDUCTION-001",
                Severity::Critical,
                "split_olap_dp_epsilons must use exact integer nano-epsilon split_dp_epsilons_nanos",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if let Some(sec) = prod.split("fn evaluate_k_anonymity_and_dp(").nth(1) {
        let body: String = sec.chars().take(1600).collect();
        if body.contains("m.successful_leaves < 5") || body.contains("noisy.round().max(5.0)") {
            findings.push(make_finding(
                "DP-EXPLICIT-COHORT-REDUCTION-001",
                Severity::Critical,
                "evaluate_k_anonymity_and_dp DP arm must not leak un-noised successful_leaves or rounded threshold",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if let Some(sec) = prod.split("fn dp_reduce_sum(").nth(1) {
        let body: String = sec.chars().take(600).collect();
        if !body.contains(".clamp(-max_sum, max_sum)") {
            findings.push(make_finding(
                "DP-EXPLICIT-COHORT-REDUCTION-001",
                Severity::Critical,
                "dp_reduce_sum must clamp bounded DP sum outputs onto [-N*b, +N*b]",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_plaid_verifier_unified_002(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("adapters/src/plaid_webhook.rs")
        || rel_str.contains("adapters/plaid/")
        || rel_str.contains("core/config/")
    {
        return;
    }
    if prod.contains("PLAID_WEBHOOK_VERIFICATION_DISABLED")
        || prod.contains("struct PlaidJwk")
        || prod.contains("struct PlaidWebhookClaims")
        || prod.contains("struct PlaidJwkResponse")
    {
        findings.push(make_finding(
            "PLAID-WEBHOOK-VERIFIER-UNIFIED-002",
            Severity::Critical,
            "Plaid webhook handlers must delegate env-bypass, header checks, and JWK types to canonical adapters::plaid_webhook",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_health_build_sha_attestation(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("api/src/routes/groups/health.rs")
        || rel_str.ends_with("app/src/routes/root_handlers.rs"))
        && (!prod.contains("GIT_COMMIT_SHA") || !prod.contains("\"build_sha\""))
    {
        findings.push(make_finding(
            "HEALTH-BUILD-SHA-ATTESTATION-001",
            Severity::Medium,
            "Primary /health handlers must emit build_sha from GIT_COMMIT_SHA for canary revision attestation",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_web_form_and_agreements_r17(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_web_surface = rel_str.contains("/website/")
        || rel_str.starts_with("relocated/web/")
        || content.contains("@shared/lib/");
    if is_web_surface
        && rel_str.ends_with("/api/contact/route.ts")
        && (content.contains("createTwentyCrmService") || content.contains("contactSchema"))
    {
        findings.push(make_finding(
            "WEB-FORM-SHARED-FORWARDER-001",
            Severity::High,
            "Site /api/contact/route.ts must delegate to @shared/lib/contact-handler instead of duplicating handler logic",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("SOVEREIGN_AGENT_FORM_URL")
        && (is_web_surface || content.contains("createTwentyCrmService"))
        && !rel_str.ends_with("sovereign-form-forwarder.ts")
        && (content.contains("createHmac(") || !content.contains("forwardSovereignFormWebhook"))
    {
        findings.push(make_finding(
            "WEB-FORM-SHARED-FORWARDER-001",
            Severity::High,
            "Website form routes must use shared forwardSovereignFormWebhook instead of cloning inline HMAC fetchers",
            file.to_path_buf(),
            1,
        ));
    }
    let is_lead_route = rel_str.ends_with("calculator-lead/route.ts")
        || rel_str.ends_with("launch-signup/route.ts")
        || rel_str.ends_with("partner-application/route.ts")
        || rel_str.ends_with("provider-application/route.ts");
    if is_lead_route
        && content.contains("createTwentyCrmService")
        && !content.contains("forwardSovereignFormWebhook")
    {
        findings.push(make_finding(
            "WEB-FORM-SHARED-FORWARDER-001",
            Severity::High,
            "CRM lead route must forward submissions via shared forwardSovereignFormWebhook",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agreements.ts")
        && content.contains("CONVERSATIONAL_FORM_URLS")
        && (content.contains("/d/safe'") || content.contains("/d/nda'"))
    {
        findings.push(make_finding(
            "WEB-DOCUMENSO-ENTITY-SLUG-001",
            Severity::High,
            "Agreement form URLs must use entity-prefixed slugs (e.g. freshcredit-com-safe), never bare /d/safe or /d/nda",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_twenty_object_schema_parity(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".object.ts") && !rel_str.ends_with(".view.ts") {
        return;
    }
    let mut seen_uuids = HashSet::new();
    let mut dup_uuid = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("universalIdentifier:") {
            if let Some(id) = t.split('\'').nth(1) {
                if !seen_uuids.insert(id) {
                    dup_uuid = true;
                }
            }
        }
    }
    let missing_entities = content.contains("targetEntity")
        && content.contains("defineObject")
        && [
            "freshcredit-xyz",
            "freshcredit-org",
            "freshcredit-com",
            "zaplit-inc",
            "personal-tism",
        ]
        .iter()
        .any(|e| !content.contains(e));
    if dup_uuid || missing_entities {
        findings.push(make_finding(
            "TWENTY-OBJECT-SCHEMA-PARITY-001",
            Severity::High,
            "Twenty CRM object schema has duplicate universalIdentifier UUIDs or missing legal-entity targetEntity options",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_k8s_entity_namespace_isolation(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_manifest = rel_str.ends_with("workloads.toml")
        || (rel_str.contains("infra/k8s/")
            && (rel_str.ends_with(".toml")
                || rel_str.ends_with(".yaml")
                || rel_str.ends_with(".yml")));
    if is_manifest
        && (content.contains("namespace = \"freshcredit\"")
            || content.contains("primary_namespace = \"freshcredit\"")
            || content.contains("core_namespace = \"freshcredit\""))
    {
        findings.push(make_finding(
            "K8S-ENTITY-NAMESPACE-ISOLATION-001",
            Severity::High,
            "K8s workloads/manifests must scope namespaces by legal entity (freshcredit-com), never flat 'freshcredit'",
            file.to_path_buf(),
            1,
        ));
    }
}
