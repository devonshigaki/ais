use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round199_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_swift_r199(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_pool_split_lease_r199(ctx, prod, findings) {
        return;
    }
    if check_vault_batch_and_memo_r199(ctx, prod, findings) {
        return;
    }
    check_morpho_and_tombstone_r199(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_swift_r199(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("Capabilities/Home/HomeKitManager.swift")
        || ctx.norm.contains("r199_fc/HomeKitManager.swift"))
        && ctx.raw.contains("class LocalDiscoveryManager")
        && (!ctx.raw.contains("isScanWindowActive")
            || !ctx.raw.contains("maxDiscoveredPeripherals")
            || !ctx.raw.contains("withTaskCancellationHandler"))
    {
        emit(
            ctx,
            findings,
            "MOB-IOS-BLE-GPS-R199-FC-004",
            Severity::High,
            "iOS HomeKitManager LocalDiscoveryManager must gate centralManagerDidUpdateState with isScanWindowActive, cancel on task cancellation, and cap maxDiscoveredPeripherals",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Location/LocationService.swift")
        || ctx.norm.contains("r199_fc/LocationService.swift"))
        && ctx.raw.contains("func requestLocationOnce")
        && (!ctx.raw.contains("withTaskCancellationHandler")
            || !ctx.raw.contains("stopUpdatingLocation"))
    {
        emit(
            ctx,
            findings,
            "MOB-IOS-BLE-GPS-R199-FC-004",
            Severity::High,
            "iOS LocationService requestLocationOnce must handle task cancellation and call stopUpdatingLocation",
        );
        return true;
    }
    false
}

fn check_pool_split_lease_r199(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("app/src/services/plaid_sync.rs")
        || ctx.norm.contains("r199_fc/plaid_sync_lease.rs"))
        && prod.contains("fn sync_item_transactions_leased")
        && (prod.contains("load_sync_cursor_and_reregister(")
            || !prod.contains("record_sync_ledger_and_state(state, commit_shared_conn"))
    {
        emit(
            ctx,
            findings,
            "POOL-SPLIT-LEASE-R199-FC-001",
            Severity::Critical,
            "plaid_sync.rs must drop pre_shared_conn before Plaid HTTP calls and reuse commit_shared_conn without nested shared_pool permits",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("app/src/services/plaid_sync/investments.rs")
        || ctx.norm.contains("r199_fc/investments_lease.rs"))
        && prod.contains("fn sync_item_investments")
        && (!prod.contains("tokio::join!") || !prod.contains("connect_hardened_arc"))
    {
        emit(
            ctx,
            findings,
            "POOL-SPLIT-LEASE-R199-FC-001",
            Severity::Critical,
            "plaid_sync/investments.rs must drop pre_shared before concurrent tokio::join! fetches and use connect_hardened_arc",
        );
        return true;
    }
    if (ctx.norm.ends_with("app/src/services/sync_orchestrator.rs")
        || ctx.norm.contains("r199_fc/sync_orchestrator.rs"))
        && prod.contains("struct SyncOrchestrator")
        && (!prod.contains("post_oauth_refresh_token_split")
            || !prod.contains("ensure_not_shredded_conn"))
    {
        emit(
            ctx,
            findings,
            "POOL-SPLIT-LEASE-R199-FC-001",
            Severity::Critical,
            "SyncOrchestrator must split OAuth refresh leases around HTTP calls and reuse conn for shred checks",
        );
        return true;
    }
    false
}

fn check_vault_batch_and_memo_r199(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("app/src/services/plaid_sync.rs")
        || ctx.norm.contains("r199_fc/plaid_sync_batch.rs"))
        && prod.contains("fn merge_page_into_vault")
        && (!prod.contains("resolve_vault_account_ids_batch")
            || !prod.contains("batch_upsert_vault_transactions")
            || !prod.contains("collect_superseded_pending_ids"))
    {
        emit(
            ctx,
            findings,
            "VAULT-BATCH-AND-INGEST-MEMO-R199-FC-002",
            Severity::High,
            "plaid_sync.rs must batch vault transaction upserts, pre-resolve account ids, and dedupe pending_transaction_id",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("app/src/services/plaid_sync/trust_ledger.rs")
        || ctx.norm.contains("r199_fc/trust_ledger.rs"))
        && prod.contains("fn record_trust_ledger_events_ready")
        && (!prod.contains("PrefetchedPhysioEnvelope") || !prod.contains("connect_hardened_arc"))
    {
        emit(
            ctx,
            findings,
            "VAULT-BATCH-AND-INGEST-MEMO-R199-FC-002",
            Severity::High,
            "trust_ledger.rs must prefetch biometric coupling windows once and batch-upsert inside Immediate tx",
        );
        return true;
    }
    if (ctx.norm.ends_with("adapters/src/data_ingestion.rs")
        || ctx.norm.contains("r199_fc/data_ingestion.rs"))
        && prod.contains("struct SharedDbIngestor")
        && (!prod.contains("is_ingest_schema_memoized")
            || !prod.contains("append_integrity_ops_for_user_batch"))
    {
        emit(
            ctx,
            findings,
            "VAULT-BATCH-AND-INGEST-MEMO-R199-FC-002",
            Severity::High,
            "SharedDbIngestor must memoize schema initialization via Weak<Database> and batch integrity_ops hash chains",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("engine/src/repositories/data_plane_policy.rs")
        || ctx.norm.contains("r199_fc/data_plane_policy.rs"))
        && prod.contains("fn resolve_live_tenant_roots_and_shred_check")
        && !prod.contains("connect_hardened_arc")
    {
        emit(
            ctx,
            findings,
            "VAULT-BATCH-AND-INGEST-MEMO-R199-FC-002",
            Severity::High,
            "data_plane_policy.rs must use pooled connect_hardened_arc for live root/shred resolution",
        );
        return true;
    }
    false
}

fn check_morpho_and_tombstone_r199(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("app/src/routes/provider/mod.rs")
        || ctx.norm.contains("r199_fc/provider_mod.rs"))
        && prod.contains("/offers/:id/funding-vault")
        && !prod.contains("/offers/:id/outcomes")
    {
        emit(
            ctx,
            findings,
            "MORPHO-WEB-OUTCOME-AND-ENCAP-R199-FC-003",
            Severity::High,
            "Provider web router must pair /offers/:id/funding-vault with /offers/:id/outcomes parity",
        );
        return;
    }
    let is_zk_tombstone_owner = ctx.norm.ends_with("services/vault_keys.rs")
        || ctx.norm.ends_with("services/account_deletion.rs");
    if !is_zk_tombstone_owner
        && !ctx.norm.contains("ais-core/")
        && !ctx.norm.contains("xtask/")
        && prod.contains("UPDATE zk_vault_records SET")
        && prod.contains("zk_envelope = 'DELETED'")
    {
        emit(
            ctx,
            findings,
            "MORPHO-WEB-OUTCOME-AND-ENCAP-R199-FC-003",
            Severity::High,
            "Raw UPDATE zk_vault_records tombstones must stay encapsulated in services::{vault_keys,account_deletion}",
        );
    }
}
