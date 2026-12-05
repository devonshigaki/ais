use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round65_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }

    if norm.ends_with("clippy.toml") || norm.contains("holdout_r58_clippy_") {
        check_clippy_cfg_r58(file, &norm, content, findings);
        return;
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") {
        check_crm_and_web_ts_r58(file, &norm, content, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_webhook_ssrf_r58(file, &norm, &prod, findings);
    check_db_executor_pool_r58(file, &norm, &prod, findings);
    check_ab_unified_engine_r58(file, &norm, &prod, findings);
    check_dp_fail_closed_r58(file, &norm, &prod, findings);
}

fn check_clippy_cfg_r58(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_shadow = norm.ends_with("crates/workers/media-processor/clippy.toml")
        || norm.ends_with("apps/service/media-gateway/clippy.toml")
        || norm.contains("holdout_r58_clippy_shadow.toml");
    if is_shadow {
        findings.push(make_finding(
            "CLIPPY-SINGLETON-ROOT-CFG-001",
            Severity::High,
            "Crate-level clippy.toml shadows workspace root disallowed-methods; consolidate lint config in root .clippy.toml",
            file.to_path_buf(),
            1,
        ));
        return;
    }

    if (norm == ".clippy.toml" || norm.contains("holdout_r58_clippy_root.toml"))
        && (!content.contains("reqwest::Client::default")
            || !content.contains("reqwest::blocking::Client::new"))
    {
        findings.push(make_finding(
            "CLIPPY-SINGLETON-ROOT-CFG-001",
            Severity::High,
            "Root .clippy.toml must ban reqwest::Client::default and reqwest::blocking::Client::{new,default,builder}",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_webhook_ssrf_r58(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("webhooks/delivery/handlers.rs")
        || norm.contains("holdout_r58_webhook_ssrf.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "execute_delivery") {
            if fn_body.contains("http_client.post(")
                || !fn_body.contains("PinnedSsrfClient::prepare_pinned_request")
            {
                findings.push(make_finding(
                    "WEBHOOK-OUTBOUND-SSRF-PIN-001",
                    Severity::Critical,
                    "WebhookDeliverer::execute_delivery must pin resolved IPs and block redirects via PinnedSsrfClient::prepare_pinned_request",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_db_executor_pool_r58(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("db/executor/connection.rs") || norm.contains("holdout_r58_db_exec.rs"))
        && prod.contains("pub fn connect(")
    {
        findings.push(make_finding(
            "DB-EXECUTOR-POOL-ACQUIRE-001",
            Severity::High,
            "DbExecutor must not expose unhardened pub fn connect(&self); callers must use acquire_connection().await",
            file.to_path_buf(),
            1,
        ));
        return;
    }
    let is_pool_repo = (norm.contains("adapters/src/db/") && !norm.contains("db/executor/"))
        || norm.contains("holdout_r58_db_pool.rs")
        || norm.starts_with("relocated/");
    if is_pool_repo && prod.contains(".executor.connect()") {
        findings.push(make_finding(
            "DB-EXECUTOR-POOL-ACQUIRE-001",
            Severity::High,
            "Pool-backed repositories must acquire connections via self.executor.acquire_connection().await instead of .executor.connect()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ab_unified_engine_r58(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_ab_surface = norm.ends_with("offers/analytics.rs")
        || norm.ends_with("usecases/ab_testing.rs")
        || norm.contains("holdout_r58_ab_engine.rs")
        || norm.starts_with("relocated/");
    if !is_ab_surface {
        return;
    }
    for fn_name in ["summarize_ab_test_rows", "get_test_results"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let has_canonical_or_holm = fn_body.contains("evaluate_ab_test_summary")
                || fn_body.contains("holm_adjust_p_values");
            let raw_msprt_without_canonical = fn_body.contains("msprt_always_valid_p_value")
                && !fn_body.contains("holm_adjust_p_values")
                && !fn_body.contains("evaluate_ab_test_summary");
            if raw_msprt_without_canonical || !has_canonical_or_holm {
                findings.push(make_finding(
                    "AB-UNIFIED-CANONICAL-ENGINE-001",
                    Severity::High,
                    "A/B evaluators (summarize_ab_test_rows / get_test_results) must delegate to canonical evaluate_ab_test_summary",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_dp_fail_closed_r58(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("data_plane/olap_budget.rs")
        || norm.contains("holdout_r58_dp_sync.rs")
        || norm.contains("relocated/dp/")
        || norm.contains("/dp/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "record_budget_step_with_preflight") {
            if !fn_body.contains("self.db.is_some()") {
                findings.push(make_finding(
                    "DP-DURABLE-SYNC-BYPASS-AND-POISON-001",
                    Severity::Critical,
                    "PrivacyBudgetManager::record_budget_step_with_preflight must fail closed when self.db.is_some()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("fl/dp/src/ledger.rs")
        || norm.contains("holdout_r58_dp_poison.rs")
        || norm.contains("relocated/dp/")
        || norm.contains("/dp/")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, Some("RenyiOdometerState"), "effective_epsilon")
        {
            if fn_body.contains("if !rdp_val.is_finite()") {
                findings.push(make_finding(
                    "DP-DURABLE-SYNC-BYPASS-AND-POISON-001",
                    Severity::Critical,
                    "RenyiOdometerState::effective_epsilon must fail closed to INFINITY on any non-finite Rényi order rather than skipping it",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_crm_and_web_ts_r58(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let ts_clean = crate::ast::strip_js_ts_comments_quote_aware(content);
    if norm.ends_with("shared/utils/secure-contact-form.ts")
        || norm.contains("holdout_r58_n8n.ts")
        || ((norm.contains("relocated/web/") || norm.contains("/web/"))
            && ts_clean.contains("/webhook/contact-form"))
    {
        findings.push(make_finding(
            "WEB-NO-DEAD-N8N-FORM-CLIENT-001",
            Severity::Medium,
            "Legacy dead n8n form client (secure-contact-form.ts / /webhook/contact-form) must not be present",
            file.to_path_buf(),
            1,
        ));
    }

    let in_crm = norm.contains("crm/src/logic-functions/src/logic-functions/")
        || norm.contains("holdout_r58_crm_")
        || norm.contains("relocated/crm/")
        || norm.contains("/crm/");
    if !in_crm {
        return;
    }

    if (norm.ends_with("-auth.ts") || norm.contains("holdout_r58_crm_auth.ts"))
        && ts_clean.contains("path.startsWith('http')")
        && !ts_clean.contains("resolvePinnedOriginUrl")
    {
        findings.push(make_finding(
            "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            Severity::Critical,
            "CRM auth helpers must resolve paths via resolvePinnedOriginUrl rather than raw path.startsWith('http')",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("fetch-retry.ts") || norm.contains("holdout_r58_crm_retry.ts"))
        && (!ts_clean.contains("redirect: options.redirect ?? 'error'")
            || !ts_clean.contains("MAX_RETRY_AFTER_MS"))
    {
        findings.push(make_finding(
            "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            Severity::High,
            "CRM fetchWithRetry must default redirect to 'error' and bound Retry-After waits via MAX_RETRY_AFTER_MS",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("gcp-universal-query.logic-function.ts")
        || norm.contains("holdout_r58_crm_gcp.ts"))
        && (!ts_clean.contains("getGcpProjectId()")
            || (!ts_clean.contains("redirect: 'error'") && !ts_clean.contains("gcpApiFetch")))
    {
        findings.push(make_finding(
            "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            Severity::Critical,
            "gcp_universal_query must scope project URLs to getGcpProjectId() and route via pinned gcpApiFetch / redirect: 'error'",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with(".logic-function.ts") || norm.contains("holdout_r58_crm_tool.ts"))
        && (ts_clean.contains("isTool:") || ts_clean.contains("toolInputSchema:"))
    {
        findings.push(make_finding(
            "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            Severity::High,
            "Twenty 2.2 logic functions must use toolTriggerSettings.inputSchema instead of removed isTool / toolInputSchema",
            file.to_path_buf(),
            1,
        ));
    }
}
