use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round27_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        if content.contains("SOVEREIGN_AGENT_FORM_URL")
            && content.contains("fetch(")
            && !rel_str.ends_with("/api/contact/route.ts")
            && !rel_str.ends_with("/api/submit-form/route.ts")
            && ((!content.contains("isAllowedSovereignFormUrl")
                && !content.contains("isAllowedRelayUrl"))
                || (!content.contains("redirect: \"error\"")
                    && !content.contains("redirect: 'error'")))
        {
            findings.push(make_finding(
                "WEB-FORM-FORWARDER-REDIRECT-AND-SCHEME-002",
                Severity::High,
                "Form webhook forwarder must validate target scheme (HTTPS or .svc.cluster.local) and enforce redirect: \"error\"",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_dp_olap_cap_and_cohort_oracle(file, &prod, findings);
    check_jwt_hosted_strength_and_iat(file, &prod, findings);
    check_rfc9110_bearer_parity(file, &prod, findings);
    check_srm_variant_case_parity(file, &prod, findings);
}

fn check_dp_olap_cap_and_cohort_oracle(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "validate_tenant_budget_cap",
        "verify_durable_tenant_limits",
        "check_cohort_cap_tx",
        "verify_constituent_limits",
        "record_budget_step_with_preflight",
        "debit_cohort_budget_tx",
        "read_cohort_budget_state_tx",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let leaks_cap_or_key = fn_body.contains("({effective_cap")
                || fn_body.contains("cap: {")
                || fn_body.contains("for cohort {cohort_key}")
                || fn_body.contains("for '{cohort_key}'");
            let leaks_db_err = fn_body.contains("\"database_error\"")
                && fn_body.contains("format!(")
                && (fn_body.contains("{e}") || fn_body.contains("{err}"));
            if leaks_cap_or_key || leaks_db_err {
                findings.push(make_finding(
                    "DP-OLAP-CAP-AND-COHORT-ORACLE-003",
                    Severity::Critical,
                    "OLAP/MCP DP budget errors must be constant strings without leaking per-user cap, cohort_key, or raw DB errors",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_jwt_hosted_strength_and_iat(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct JwtManager") {
        for fn_name in ["new", "try_new", "build_with_env_and_claims"] {
            for fn_body in extract_all_rust_fn_spans(prod, Some("JwtManager"), fn_name) {
                if fn_body.contains("is_production()") && !fn_body.contains("is_hosted()") {
                    findings.push(make_finding(
                        "AUTH-JWT-HOSTED-STRENGTH-AND-IAT-002",
                        Severity::Critical,
                        "JwtManager secret strength checks must enforce is_hosted() (Staging + Production)",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, Some("JwtManager"), "validate_token_full") {
            if !fn_body.contains(".iat >") {
                findings.push(make_finding(
                    "AUTH-JWT-HOSTED-STRENGTH-AND-IAT-002",
                    Severity::Critical,
                    "JwtManager::validate_token_full must reject future-dated claims.iat beyond leeway",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "create_jwt_manager") {
        if fn_body.contains("0123456789abcdef0123456789abcdef") && !fn_body.contains("is_hosted") {
            findings.push(make_finding(
                "AUTH-JWT-HOSTED-STRENGTH-AND-IAT-002",
                Severity::Critical,
                "create_jwt_manager must fail closed on is_hosted() when JWT_SECRET is missing",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_rfc9110_bearer_parity(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "principal_scope_digest",
        "has_valid_bearer_auth",
        "is_csrf_exempt",
        "extract_bearer",
        "extract_bearer_token",
        "extract_jwt",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("strip_prefix(\"Bearer \")")
                || fn_body.contains("starts_with(\"Bearer \")")
            {
                findings.push(make_finding(
                    "HTTP-BEARER-IDEMPOTENCY-CSRF-PARITY-002",
                    Severity::High,
                    "Auth, CSRF, and Idempotency Bearer extractors must parse the scheme case-insensitively per RFC 9110 §11.1",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_srm_variant_case_parity(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["has_allocation_srm", "active_arm_missing_samples"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !fn_body.contains("variants_match")
                && !fn_body.contains("is_control_variant")
                && !fn_body.contains("eq_ignore_ascii_case")
            {
                findings.push(make_finding(
                    "STAT-SRM-VARIANT-CASE-PARITY-002",
                    Severity::High,
                    "SRM allocation matchers must match 'control' case-insensitively via variants_match",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
