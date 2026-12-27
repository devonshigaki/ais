//! Round-191-FC boundary rules
use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round191_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if check_mob_r191(ctx, findings) || check_js_r191(ctx, findings) {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        let _ = check_priv_r191(ctx, prod, findings)
            || check_crypto_rust_r191(ctx, prod, findings)
            || check_mem_rust_r191(ctx, prod, findings)
            || check_rbac_r191(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
fn check_priv_r191(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("routes/native_health/review.rs")
        || ctx.norm.contains("r191_fc/native_health_review.rs"))
        && prod.contains("persist_approved_health_mirror_and_purge")
        && (prod.contains("is_full_approval")
            || !prod.contains("clear_native_health_staging(staging_id, user_id)")
            || (prod.contains("approve_health_staging")
                && !prod.contains("update_native_health_metrics")))
    {
        emit(ctx, findings, "PRIV-R191-FC-001", Severity::Critical, "native_health/review.rs must scrub partial metrics via update_native_health_metrics and purge native_health_staging under DID-ZK custody");
        return true;
    }
    false
}

fn check_mem_rust_r191(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r191_fc/blockchain_anchor.rs"))
        && prod.contains("fn collect_staged_items")
        && !prod.contains("SNAPSHOT_ARRAY_CAP")
    {
        emit(ctx, findings, "MEM-R191-FC-003", Severity::High, "blockchain_anchor.rs must bound collect_staged_items/collect_approved_data with SNAPSHOT_ARRAY_CAP");
        return true;
    }
    false
}
fn check_crypto_rust_r191(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("consumer_data/live_seeds.rs")
        || ctx.norm.contains("r191_fc/live_seeds.rs"))
        && prod.contains("staged_delete")
        && prod.contains("vault_integrity::record_op(")
    {
        emit(
            ctx,
            findings,
            "CRYPTO-R191-FC-002",
            Severity::High,
            "live_seeds.rs must call record_op_for_user on staged deletes",
        );
        return true;
    }
    if (ctx.norm.ends_with("consumer_data/reset.rs") || ctx.norm.contains("r191_fc/reset.rs"))
        && prod.contains("vault_delete_reset")
        && !prod.contains("record_op_for_user")
    {
        emit(
            ctx,
            findings,
            "CRYPTO-R191-FC-002",
            Severity::High,
            "reset.rs must call record_op_for_user on vault_delete_reset",
        );
        return true;
    }
    if (ctx.norm.ends_with("consumer/actions/connect.rs")
        || ctx.norm.contains("r191_fc/actions_connect.rs"))
        && prod.contains("disconnect_uspto_claim_internal")
        && !prod.contains("uspto_claim_delete")
    {
        emit(
            ctx,
            findings,
            "CRYPTO-R191-FC-002",
            Severity::High,
            "disconnect_uspto_claim_internal must record uspto_claim_delete",
        );
        return true;
    }
    false
}
fn check_js_r191(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let Some(js) = ctx.js_prod.as_deref() else {
        return false;
    };
    if (ctx.norm.ends_with("static/js/kilt-identity.js")
        || ctx.norm.contains("r191_fc/kilt-identity.js"))
        && js.contains("function encryptFieldForCloud")
        && (!js.contains("getCachedAesKey") || !js.contains("unlockVaultDekPromise"))
    {
        emit(
            ctx,
            findings,
            "CRYPTO-R191-FC-002",
            Severity::High,
            "kilt-identity.js must memoize CryptoKeys and single-flight unlockVaultDekPromise",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r191_fc/libsql-browser-opfs.js"))
        && js.contains("function pushToCloudZkEnvelope")
        && (!js.contains("streamPushTableZkEnvelopes") || !js.contains("purgeSourceFromLocalVault"))
    {
        emit(ctx, findings, "MEM-R191-FC-003", Severity::High, "libsql-browser-opfs.js must stream-flush ZK pushes per page and expose purgeSourceFromLocalVault");
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r191_fc/vault-backup.js"))
        && js.contains("function sealAndUploadDidLinealBackup")
        && (!js.contains("activeLinealBackupPromise") || !js.contains("LIMIT ? OFFSET ?"))
    {
        emit(
            ctx,
            findings,
            "MEM-R191-FC-003",
            Severity::High,
            "vault-backup.js must enforce single-flight backup and paginated readTableRows",
        );
        return true;
    }
    false
}
fn check_rbac_r191(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("routes/provider_offers/handlers.rs")
        || ctx.norm.contains("r191_fc/provider_offers_handlers.rs"))
        && prod.contains("pub async fn get_provider_offer")
        && (!prod.contains("!offer.is_active && offer.provider_id != auth_user_id")
            || !prod.contains("agent_protocols: existing.agent_protocols"))
    {
        emit(ctx, findings, "RBAC-R191-FC-005", Severity::Critical, "provider_offers/handlers.rs must enforce BOLA on inactive offers and preserve PUT metadata");
        return true;
    }
    if (ctx.norm.ends_with("services/user_routing.rs")
        || ctx.norm.contains("r191_fc/user_routing.rs"))
        && prod.contains("OnboardingStatus::NewUser")
        && prod.contains("\"/consumer/onboarding\"")
    {
        emit(
            ctx,
            findings,
            "RBAC-R191-FC-005",
            Severity::High,
            "user_routing.rs must route OnboardingStatus::NewUser to /consumer/get-started",
        );
        return true;
    }
    false
}
fn check_mob_r191(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("FreshCreditConnect/FreshCreditConnect.entitlements")
        || ctx.norm.contains("r191_fc/FreshCreditConnect.entitlements"))
        && ctx.raw.contains("com.apple.developer.healthkit")
        && !ctx.raw.contains("com.apple.developer.journal.allow")
    {
        emit(
            ctx,
            findings,
            "MOB-R191-FC-004",
            Severity::High,
            "FreshCreditConnect.entitlements must include com.apple.developer.journal.allow",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Health/HealthManager.swift")
        || ctx.norm.contains("r191_fc/HealthManager.swift"))
        && ctx.raw.contains("class HealthManager")
        && (!ctx.raw.contains("HKActivitySummaryQuery") || !ctx.raw.contains("HKClinicalType"))
    {
        emit(ctx, findings, "MOB-R191-FC-004", Severity::High, "HealthManager.swift must isolate HKClinicalType auth and implement HKActivitySummaryQuery");
        return true;
    }
    if (ctx.norm.ends_with("Capabilities/Books/BooksManager.swift")
        || ctx.norm.contains("r191_fc/BooksManager.swift"))
        && ctx.raw.contains("class BooksManager")
        && !ctx.raw.contains("UIDocumentPickerViewController")
    {
        emit(
            ctx,
            findings,
            "MOB-R191-FC-004",
            Severity::High,
            "BooksManager.swift must present UIDocumentPickerViewController",
        );
        return true;
    }
    false
}
