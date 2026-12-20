//! Round-186-FC boundary rules:
//!   1. ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001
//!   2. REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002
//!   3. BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003
//!   4. BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004
//!   5. MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005

use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round186_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if check_non_rust_r186(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r186(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_non_rust_r186(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r186_fc/browser_skip.js"))
        && ctx.raw.contains("tablesWithoutUserId")
        && !ctx.raw.contains("'device_attestation_keys'")
    {
        emit(
            ctx,
            findings,
            "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003",
            Severity::High,
            "Browser sync tablesWithoutUserId must skip device_attestation_keys (no user_id column)",
        );
        return true;
    }
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r186_fc/unified_schema.sql"))
        && ctx
            .raw
            .contains("CREATE TABLE IF NOT EXISTS p2p_signaling_messages")
        && (!ctx.raw.contains("idx_p2p_messages_delivered_dt_created")
            || !ctx
                .raw
                .contains("idx_native_health_upload_chunks_dt_expires")
            || !ctx.raw.contains("idx_report_shares_turso_fallback"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003",
            Severity::High,
            "unified_schema.sql must define covering/partial GC indexes for p2p_signaling_messages, native_health_upload_chunks, and report_shares",
        );
        return true;
    }
    if (ctx.norm.ends_with("capabilities/home/BleGattManager.kt")
        || ctx.norm.contains("r186_fc/BleGattManager.kt"))
        && ctx.raw.contains("BluetoothGattCallback")
        && ((!ctx
            .raw
            .contains("value: ByteArray,\n                status: Int")
            && !ctx.raw.contains("value: ByteArray, status: Int"))
            || !ctx.raw.contains("onDescriptorWrite"))
    {
        emit(
            ctx,
            findings,
            "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005",
            Severity::High,
            "BleGattManager.kt must implement Android API 33+ 4-arg onCharacteristicRead and onDescriptorWrite GATT serialization",
        );
        return true;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r186_fc/BridgeHandler.swift"))
        && ctx.raw.contains("func routeAuthAndSecurityMethod")
        && !ctx.raw.contains("routeBiometricMethod")
    {
        emit(
            ctx,
            findings,
            "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005",
            Severity::Medium,
            "BridgeHandler.swift must decompose routeAuthAndSecurityMethod into domain sub-routers (CCN <= 10)",
        );
        return true;
    }
    false
}

fn check_rust_r186(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("app/src/services/plaid_sync.rs")
        || ctx.norm.contains("r186_fc/plaid_sync.rs"))
        && prod.contains("fn run_user_plaid_sync")
        && extract_all_rust_fn_spans(prod, None, "run_user_plaid_sync")
            .iter()
            .any(|b| !b.contains("is_user_did_zk_custody"))
    {
        emit(
            ctx,
            findings,
            "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001",
            Severity::Critical,
            "run_user_plaid_sync must check is_user_did_zk_custody before /transactions/sync cursor advancement",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("app/src/services/plaid_sync/investments.rs")
        || ctx.norm.contains("r186_fc/plaid_investments.rs"))
        && prod.contains("fn run_user_plaid_investments_sync")
        && extract_all_rust_fn_spans(prod, None, "run_user_plaid_investments_sync")
            .iter()
            .any(|b| !b.contains("is_user_did_zk_custody"))
    {
        emit(
            ctx,
            findings,
            "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001",
            Severity::Critical,
            "run_user_plaid_investments_sync must gate on is_user_did_zk_custody",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/services/sync_orchestrator.rs")
        || ctx.norm.contains("r186_fc/sync_orchestrator.rs"))
        && prod.contains("fn ingest_oauth_payload_to_vault")
    {
        if extract_all_rust_fn_spans(prod, None, "ingest_oauth_payload_to_vault")
            .iter()
            .any(|b| !b.contains("is_user_did_zk_custody"))
        {
            emit(
                ctx,
                findings,
                "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001",
                Severity::Critical,
                "ingest_oauth_payload_to_vault must gate on is_user_did_zk_custody before vault or shared_db ingest",
            );
            return;
        }
        if extract_all_rust_fn_spans(prod, None, "execute_revery_refresh")
            .iter()
            .any(|b| !b.contains("is_user_did_zk_custody"))
        {
            emit(
                ctx,
                findings,
                "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002",
                Severity::Critical,
                "execute_revery_refresh must gate on is_user_did_zk_custody",
            );
            return;
        }
    }
    if (ctx.norm.ends_with("app/src/services/revery/sync.rs")
        || ctx.norm.ends_with("app/src/services/revery/staging.rs")
        || ctx.norm.contains("r186_fc/revery_sync.rs"))
        && (prod.contains("fn sync_scores") || prod.contains("fn stage_credit_report"))
        && !prod.contains("is_did_zk_custody")
    {
        emit(
            ctx,
            findings,
            "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002",
            Severity::Critical,
            "Revery sync and staging paths must enforce is_did_zk_custody blindness",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/revery_scores_refresh.rs")
        || ctx.norm.contains("r186_fc/revery_scores_refresh.rs"))
        && prod.contains("fn perform_consumer_score_refresh")
        && !prod.contains("is_did_zk_row")
    {
        emit(
            ctx,
            findings,
            "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002",
            Severity::Critical,
            "Scheduler revery_scores_refresh must skip DID-ZK custody users (is_did_zk_row)",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/routes/sharing/p2p.rs")
        || ctx.norm.contains("r186_fc/sharing_p2p.rs"))
        && prod.contains("fn revoke_third_party_fallback")
        && prod.contains("TursoPlatformClient::new")
    {
        emit(
            ctx,
            findings,
            "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003",
            Severity::High,
            "revoke_third_party_fallback must reuse active_platform_client() instead of TursoPlatformClient::new()",
        );
        return;
    }
    if (ctx.norm.ends_with("scheduler/src/jobs/mod.rs")
        || ctx.norm.contains("r186_fc/scheduler_mod.rs"))
        && prod.contains("fn resolve_pooled_conn")
        && !prod.contains("connect_hardened_arc")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004",
            Severity::High,
            "scheduler resolve_pooled_conn must use connect_hardened_arc",
        );
        return;
    }
    if (ctx.norm.ends_with("staging/src/staging/plaid/stage.rs")
        || ctx.norm.ends_with("api/src/routes/staging_publications.rs")
        || ctx.norm.contains("r186_fc/bounded_fanout.rs"))
        && prod.contains("join_all(")
        && !prod.contains(".chunks(")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004",
            Severity::High,
            "DB/staging bulk fan-out must bound concurrency with .chunks(4) instead of unbounded join_all",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r186_fc_rules_positive_and_negative() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &pallets).expect("ctx");
            let mut out = Vec::new();
            super::check_round186_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r186_fc/plaid_sync.rs",
            "pub async fn run_user_plaid_sync(state: &AppState, user_id: &str) { let _ = state.user_db_service.get_user_cloud_client(user_id).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001"));
        assert!(run(
            "r186_fc/revery_scores_refresh.rs",
            "async fn perform_consumer_score_refresh(conn: &Connection) { let _ = upsert_scores(conn).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002"));
        assert!(run(
            "r186_fc/browser_skip.js",
            "const tablesWithoutUserId = ['kilt_dids', 'gtt_model_metadata'];\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003"));
        assert!(run(
            "r186_fc/bounded_fanout.rs",
            "async fn purge(updates: Vec<i64>) { let _ = futures::future::join_all(updates.into_iter().map(|_| async {})).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004"));
        assert!(run(
            "r186_fc/BleGattManager.kt",
            "class BleGattManager { fun read() { val cb = object : BluetoothGattCallback() { override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, s: Int) {} } } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005"));
    }
}
