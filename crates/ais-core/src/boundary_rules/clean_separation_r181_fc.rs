//! Round-181-FC boundary rules:
//!   1. WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001
//!   2. WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002
//!   3. DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003
//!   4. PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004
//!   5. INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round181_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }

    if check_manifest_and_js_r181(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r181(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_manifest_and_js_r181(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm == "Cargo.toml"
        || ctx.norm.ends_with("/Cargo.toml")
        || ctx.norm.contains("r181_fc/Cargo.toml"))
        && ctx.raw.contains("[workspace]")
        && (ctx.raw.contains("apps/product/") || ctx.norm.contains("r181_fc/"))
        && !ctx.raw.contains("default-members")
    {
        emit(
            ctx,
            findings,
            "WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001",
            Severity::High,
            "Root workspace Cargo.toml must define default-members isolating product crates",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r181_fc/libsql_browser_opfs.js"))
        && ctx.raw.contains("pushToCloudHTTP")
        && (!ctx.raw.contains("buildIncrementalPushQuery")
            || !ctx.raw.contains("selectPushCursorColumn"))
    {
        emit(
            ctx,
            findings,
            "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005",
            Severity::High,
            "libsql-browser-opfs.js must use incremental pushCursors (buildIncrementalPushQuery + selectPushCursorColumn)",
        );
        return true;
    }
    false
}

fn check_rust_r181(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("api/src/routes/data_plane.rs")
        || ctx.norm.contains("r181_fc/data_plane.rs"))
        && prod.contains("fn resolve_preloaded_tenant_entry")
        && (!prod.contains("is_did_zk_row") || !prod.contains("fetch_user_vault_key"))
    {
        emit(
            ctx,
            findings,
            "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002",
            Severity::Critical,
            "data_plane::resolve_preloaded_tenant_entry must fail closed on is_did_zk_row even when BYOK is disabled",
        );
        return;
    }
    if (ctx.norm.ends_with("reports/generate/user_report.rs")
        || ctx.norm.contains("r181_fc/user_report.rs"))
        && prod.contains("fn create_report_from_user_data")
        && !prod.contains("is_user_did_zk_custody_db")
    {
        emit(
            ctx,
            findings,
            "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002",
            Severity::Critical,
            "user_report must gate DID-ZK reports via is_user_did_zk_custody_db so server stores zero raw PII",
        );
        return;
    }
    if (ctx.norm.ends_with("wiring_legacy/state/services.rs")
        || ctx.norm.contains("r181_fc/wiring_services.rs"))
        && prod.contains("AppPlaidKeyResolver")
        && prod.contains("ClientDidCustodyOnly")
        && !prod.contains("provision_account_dek")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003",
            Severity::Critical,
            "AppPlaidKeyResolver must support ClientDidCustodyOnly via shreddable provision_account_dek",
        );
        return;
    }
    if (ctx.norm.ends_with("services/settlement_flywheel.rs")
        || ctx.norm.contains("r181_fc/settlement_flywheel.rs"))
        && prod.contains("fn store_oauth_payload")
        && !prod.contains("seal_payload_to_did_public_key")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003",
            Severity::Critical,
            "settlement_flywheel::store_oauth_payload must seal staged OAuth payloads via seal_payload_to_did_public_key under ClientDidCustodyOnly",
        );
        return;
    }
    if (ctx.norm.ends_with("services/vault_backup.rs")
        || ctx.norm.contains("r181_fc/vault_backup.rs"))
        && prod.contains("fn query_live_integrity_tip")
        && (!prod.contains("query_user_integrity_watermark_o1")
            || prod.contains("SELECT MAX(seq) FROM integrity_ops"))
    {
        emit(
            ctx,
            findings,
            "PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004",
            Severity::Critical,
            "vault_backup::query_live_integrity_tip must use per-user O(1) query_user_integrity_watermark_o1 instead of global MAX(seq)",
        );
        return;
    }
    if (ctx.norm.ends_with("shared-wiring/src/conn_cache.rs")
        || ctx.norm.contains("r181_fc/conn_cache.rs"))
        && prod.contains("fn checkin")
        && !prod.contains("evict_conn_cache_if_full")
    {
        emit(
            ctx,
            findings,
            "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005",
            Severity::High,
            "conn_cache::checkin must enforce hard MAX_CACHED_DBS eviction via evict_conn_cache_if_full",
        );
        return;
    }
    if (ctx.norm.ends_with("api/src/routes/archives.rs")
        || ctx.norm.contains("r181_fc/archives.rs"))
        && prod.contains("fn assemble_cas_blob")
        && !prod.contains("Vec::with_capacity")
    {
        emit(
            ctx,
            findings,
            "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005",
            Severity::High,
            "archives::assemble_cas_blob must pre-allocate Vec::with_capacity and fast-path single-chunk blobs",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::check_round181_fc_rules;
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<crate::findings::Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round181_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r181_fc_rules_positive_and_negative() {
        assert!(run_probe(
            "r181_fc/Cargo.toml",
            "[workspace]\nmembers = [\"apps/product/app\"]\n",
        )
        .iter()
        .any(|f| f.rule_code == "WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001"));

        assert!(run_probe(
            "r181_fc/data_plane.rs",
            "async fn resolve_preloaded_tenant_entry() { if byok { return None; } None }\n",
        )
        .iter()
        .any(|f| f.rule_code == "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002"));

        assert!(run_probe(
            "r181_fc/wiring_services.rs",
            "struct AppPlaidKeyResolver; fn x() { match e { VaultKeyError::ClientDidCustodyOnly(_) => Err(e) } }\n",
        )
        .iter()
        .any(|f| f.rule_code == "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003"));

        assert!(run_probe(
            "r181_fc/vault_backup.rs",
            "async fn query_live_integrity_tip() { conn.query(\"SELECT MAX(seq) FROM integrity_ops\", ()); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004"));

        assert!(run_probe(
            "r181_fc/conn_cache.rs",
            "pub fn checkin() { let mut v = Vec::new(); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005"));

        assert!(run_probe(
            "r181_fc/vault_backup.rs",
            "async fn query_live_integrity_tip(c: &Connection, u: &str) { query_user_integrity_watermark_o1(c, u).await }\n",
        )
        .is_empty());
    }
}
