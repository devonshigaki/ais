use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn check_round96_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_oauth_fenced_cas_and_revoke_r94(ctx.file, prod, findings);
        check_multi_tenant_delete_pushdown_r94(ctx.file, prod, findings);
        check_domain_missingness_and_purge_r94(ctx.file, prod, findings);
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_js_domain_schema_bijection_r94(ctx.file, js_clean, findings);
    }
}

fn check_oauth_fenced_cas_and_revoke_r94(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "persist_rotated_vault_oauth_tokens") {
        let c = compact_ws(&fn_body);
        if !c.contains("validate_fencing") || !c.contains("ANDrefresh_token_ciphertext=") {
            findings.push(make_finding(
                "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
                Severity::Critical,
                "persist_rotated_vault_oauth_tokens must validate lease fencing and enforce optimistic CAS on refresh_token_ciphertext",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "connect_disconnect",
        "consumer_connect_toggle",
        "handle_provider_disconnect",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let c = compact_ws(&fn_body);
            if !c.contains("revoke_source_credentials_and_purge") {
                findings.push(make_finding(
                    "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
                    Severity::Critical,
                    "Disconnect handlers must revoke vault_credentials and purge residual source rows via revoke_source_credentials_and_purge",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_multi_tenant_delete_pushdown_r94(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let c = compact_ws(prod);
    if c.contains("DELETEFROMplaid_itemsWHEREitem_id=")
        || c.contains("DELETEFROMuser_connectionsWHEREconnection_id=")
    {
        findings.push(make_finding(
            "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
            Severity::Critical,
            "Multi-tenant DELETE statements on plaid_items/user_connections must bind user_id in WHERE clause",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_domain_missingness_and_purge_r94(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "persist_music") {
        let c = compact_ws(&fn_body);
        if !c.contains("phase_dynamics_observed") || !c.contains("skip_ratio_observed") {
            findings.push(make_finding(
                "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
                Severity::High,
                "persist_music must populate phase_dynamics_observed and skip_ratio_observed missingness indicators",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "purge_source") {
        let c = compact_ws(&fn_body);
        if c.contains("domain_feature_vectors")
            && (!c.contains("music_feature_vectors") || !c.contains("commerce_feature_vectors"))
        {
            findings.push(make_finding(
                "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
                Severity::High,
                "SharedDbIngestor::purge_source must cascade-delete across all Migration-033 domain child tables",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_js_domain_schema_bijection_r94(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if js_clean
        .contains("commerce_feature_vectors: `CREATE TABLE IF NOT EXISTS commerce_feature_vectors")
        && !js_clean.contains("spending_stability_observed")
    {
        findings.push(make_finding(
            "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            Severity::High,
            "Browser commerce_feature_vectors DDL must include spending_stability_observed",
            file.to_path_buf(),
            1,
        ));
    }
    if js_clean.contains(
        "cognitive_learning_telemetry: `CREATE TABLE IF NOT EXISTS cognitive_learning_telemetry",
    ) && (js_clean.contains("session_type TEXT NOT NULL")
        || !js_clean.contains("activity_type TEXT NOT NULL"))
    {
        findings.push(make_finding(
            "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            Severity::High,
            "Browser cognitive_learning_telemetry DDL must match Migration 033 columns (activity_type/consistency_index)",
            file.to_path_buf(),
            1,
        ));
    }
}
