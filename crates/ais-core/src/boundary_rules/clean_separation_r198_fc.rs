use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round198_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_kotlin_r198(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_idem_r198(ctx, prod, findings) {
        return;
    }
    check_batch_defi_r198(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_kotlin_r198(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("capabilities/home/BleGattManager.kt")
        || ctx.norm.contains("r198_fc/BleGattManager.kt"))
        && ctx.raw.contains("suspend fun scanBleSensors")
        && (!ctx.raw.contains("finally")
            || !ctx.raw.contains("stopScan")
            || !ctx.raw.contains("MAX_DISCOVERED_BLE_DEVICES"))
    {
        emit(
            ctx,
            findings,
            "MOB-BLE-GPS-R198-FC-003",
            Severity::High,
            "BleGattManager.kt scanBleSensors must stopScan in finally and cap MAX_DISCOVERED_BLE_DEVICES",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("capabilities/location/LocationService.kt")
        || ctx.norm.contains("r198_fc/LocationService.kt"))
        && ctx.raw.contains("suspend fun fetchCurrentLocation")
        && (!ctx.raw.contains("invokeOnCancellation")
            || !ctx.raw.contains("PRIORITY_BALANCED_POWER_ACCURACY"))
    {
        emit(
            ctx,
            findings,
            "MOB-BLE-GPS-R198-FC-003",
            Severity::High,
            "LocationService.kt fetchCurrentLocation must cancel CancellationTokenSource on coroutine cancellation",
        );
        return true;
    }
    false
}

fn check_idem_r198(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("shared-wiring/src/idempotency_durable.rs")
        || ctx.norm.contains("r198_fc/idempotency_durable.rs"))
        && prod.contains("struct PooledDurableIdempotencyStore")
        && (prod.contains("fn unix_now(")
            || prod.contains(
                "DELETE FROM idempotency_records WHERE key = ?1 AND status = 'completed'",
            )
            || !prod.contains("AND created_at = ?2")
            || !prod.contains("AND response = ?2"))
    {
        emit(
            ctx,
            findings,
            "IDEM-CAS-R198-FC-001",
            Severity::Critical,
            "PooledDurableIdempotencyStore must use single-statement atomic CAS predicates for expired/stale reclamation",
        );
        return true;
    }
    let is_cap_target = (ctx.norm.ends_with("routes/webhooks/plaid.rs")
        && prod.contains("PLAID_WEBHOOK_IN_FLIGHT")
        && !prod.contains("MAX_IN_FLIGHT_PLAID_WEBHOOKS"))
        || (ctx.norm.ends_with("routes/staging/anchor/retries.rs")
            && prod.contains("ANCHOR_RETRY_INFLIGHT")
            && !prod.contains("MAX_IN_FLIGHT_ANCHOR_RETRIES"))
        || (ctx.norm.ends_with("callback/session/steps.rs")
            && prod.contains("AUTH_PROVISION_INFLIGHT")
            && !prod.contains("MAX_IN_FLIGHT_AUTH_PROVISIONS"))
        || (ctx.norm.contains("r198_fc/inflight_cap.rs")
            && prod.contains("IN_FLIGHT")
            && !prod.contains("MAX_IN_FLIGHT_"));
    if is_cap_target {
        emit(
            ctx,
            findings,
            "IDEM-CAS-R198-FC-001",
            Severity::High,
            "Single-flight webhook/retry/auth registries must enforce MAX_IN_FLIGHT_* capacity caps",
        );
        return true;
    }
    false
}

fn check_batch_defi_r198(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("adapters/src/aave/client.rs")
        || ctx.norm.contains("r198_fc/aave_client.rs"))
        && prod.contains("struct AaveClient")
        && (!prod.contains("DEFAULT_AAVE_API_URL")
            || !prod.contains("MAINNET_ONLY")
            || !prod.contains("TESTNET_CHAIN_IDS"))
    {
        emit(
            ctx,
            findings,
            "BATCH-DEFI-R198-FC-002",
            Severity::High,
            "AaveClient must support keyless api.v3.aave.com/graphql with MAINNET_ONLY and testnet exclusion",
        );
        return;
    }
    if (ctx.norm.ends_with("services/plaid_sync.rs") || ctx.norm.contains("r198_fc/plaid_sync.rs"))
        && prod.contains("fn merge_page_did_zk_into_vault")
        && (!prod.contains("ingest_did_sealed_zk_envelopes_batch")
            || !prod.contains("tombstone_did_sealed_zk_records_batch"))
    {
        emit(
            ctx,
            findings,
            "BATCH-DEFI-R198-FC-002",
            Severity::High,
            "plaid_sync.rs merge_page_did_zk_into_vault must batch DID-ZK envelopes and tombstones in one tx",
        );
        return;
    }
    if (ctx.norm.ends_with("services/settlement_flywheel.rs")
        || ctx.norm.contains("r198_fc/settlement_flywheel.rs"))
        && prod.contains("struct SettlementFlywheelRecorder")
        && (!prod.contains("morpho_outcome_recorded")
            || !prod.contains("record_settlement_disbursement"))
    {
        emit(
            ctx,
            findings,
            "BATCH-DEFI-R198-FC-002",
            Severity::High,
            "settlement_flywheel.rs must idempotently record Morpho Vault V2 disbursements via morpho_outcome_recorded",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/webhooks/plaid.rs")
        || ctx.norm.contains("r198_fc/webhooks_plaid.rs"))
        && prod.contains("fn purge_revoked_plaid_account_vault_and_staging")
        && !prod.contains("tombstone_revoked_account_zk_vault_records")
    {
        emit(
            ctx,
            findings,
            "BATCH-DEFI-R198-FC-002",
            Severity::High,
            "webhooks/plaid.rs must delegate DID-ZK account tombstones to services::account_deletion",
        );
    }
}
