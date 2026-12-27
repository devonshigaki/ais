use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round192_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_mob_and_js_r192(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_mem_and_did_zk_r192(ctx, prod, findings) {
        return;
    }
    check_conc_r192(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_mem_and_did_zk_r192(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("shared-wiring/src/vault_keys_cache.rs")
        || ctx
            .norm
            .ends_with("app/src/services/pilot_consent_cache.rs")
        || ctx.norm.contains("r192_fc/ttl_cache.rs"))
        && prod.contains("struct ")
        && (!prod.contains("LruCache") || (prod.contains("HashMap") && prod.contains("VecDeque")))
    {
        emit(
            ctx,
            findings,
            "MEM-R192-FC-001",
            Severity::High,
            "TTL caches must use bounded lru::LruCache instead of hand-rolled (HashMap, VecDeque) order queues",
        );
        return true;
    }
    if (ctx.norm.ends_with("app/src/services/turso_platform.rs")
        || ctx.norm.contains("r192_fc/turso_platform.rs"))
        && prod.contains("resolve_byok_key_for_provision")
        && !prod.contains("ClientDidCustodyOnly")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R192-FC-002",
            Severity::Critical,
            "resolve_byok_key_for_provision must map VaultKeyError::ClientDidCustodyOnly(_) => Ok(None) to avoid post-restart DID-ZK token lockouts",
        );
        return true;
    }
    false
}

fn check_conc_r192(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("app/src/services/outbox_relay.rs")
        || ctx.norm.contains("r192_fc/outbox_relay.rs"))
        && prod.contains("impl OutboxPublisher for XcmAnchorPublisher")
        && !prod.contains("XCM anchor publisher commit pool failed")
    {
        emit(
            ctx,
            findings,
            "CONC-R192-FC-004",
            Severity::High,
            "XcmAnchorPublisher::publish must release DB pool permits before create_hash RPC",
        );
        return;
    }
    if (ctx.norm.ends_with("blockchain/src/node.rs") || ctx.norm.contains("r192_fc/node.rs"))
        && prod.contains("pub async fn try_reconnect")
        && !prod.contains("RECONNECT_GATE")
    {
        emit(
            ctx,
            findings,
            "CONC-R192-FC-004",
            Severity::High,
            "blockchain try_reconnect must single-flight serialize via RECONNECT_GATE",
        );
        return;
    }
    if (ctx.norm.ends_with("api/src/routes/archives.rs")
        || ctx.norm.contains("r192_fc/archives.rs"))
        && prod.contains("fn assemble_cas_blob")
        && !prod.contains("ARCHIVE_FINALIZE_SEMAPHORE")
    {
        emit(
            ctx,
            findings,
            "CONC-R192-FC-004",
            Severity::High,
            "assemble_cas_blob must bound concurrent 250 MB archive assemblies via ARCHIVE_FINALIZE_SEMAPHORE",
        );
    }
}

fn check_mob_and_js_r192(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/native-health-staging.js")
        || ctx.norm.contains("r192_fc/native-health-staging.js"))
        && ctx.raw.contains("approve-all")
        && !ctx.raw.contains("groupedByStagingId")
    {
        emit(
            ctx,
            findings,
            "PRIV-R192-FC-003",
            Severity::High,
            "native-health-staging.js bulk Approve All must batch per stagingId via groupedByStagingId",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r192_fc/libsql-browser-opfs.js"))
        && ctx.raw.contains("function getSessionEncryptionKey")
        && (!ctx.raw.contains("isZeroKnowledgeVaultEnabled()") || !ctx.raw.contains("X-CSRF-Token"))
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R192-FC-002",
            Severity::High,
            "libsql-browser-opfs.js getSessionEncryptionKey must skip DID-ZK and send X-CSRF-Token",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("ios/FreshCreditConnect/FreshCreditConnect/Info.plist")
        || ctx.norm.contains("r192_fc/Info.plist"))
        && ctx.raw.contains("NSHealthShareUsageDescription")
        && !ctx.raw.contains("NSFinancialDataUsageDescription")
    {
        emit(
            ctx,
            findings,
            "MOB-R192-FC-005",
            Severity::High,
            "iOS Info.plist must declare NSFinancialDataUsageDescription for FinanceKit",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("FreshCreditConnect/FreshCreditConnectDebug.entitlements")
        || ctx.norm.contains("r192_fc/Debug.entitlements"))
        && (ctx.raw.contains("com.apple.developer.financekit")
            || !ctx.raw.contains("com.apple.developer.journal.allow"))
    {
        emit(
            ctx,
            findings,
            "MOB-R192-FC-005",
            Severity::High,
            "FreshCreditConnectDebug.entitlements must include journal.allow and omit managed financekit",
        );
        return true;
    }
    if (ctx.norm.ends_with("Capabilities/Books/BooksManager.swift")
        || ctx.norm.contains("r192_fc/BooksManager.swift"))
        && ctx.raw.contains("pickerContinuation")
        && !ctx.raw.contains("continuationLock")
    {
        emit(
            ctx,
            findings,
            "MOB-R192-FC-005",
            Severity::High,
            "BooksManager.swift must guard pickerContinuation with continuationLock",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Vision/VisionService.swift")
        || ctx.norm.contains("r192_fc/VisionService.swift"))
        && ctx.raw.contains("performOCRRequests")
        && !ctx.raw.contains("downsampleCGImageIfNeeded")
    {
        emit(
            ctx,
            findings,
            "MOB-R192-FC-005",
            Severity::High,
            "VisionService.swift must bound high-res image OCR decode via downsampleCGImageIfNeeded",
        );
        return true;
    }
    false
}
