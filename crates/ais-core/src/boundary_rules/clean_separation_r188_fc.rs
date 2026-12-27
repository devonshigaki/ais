//! Round-188-FC boundary rules:
//!   1. DB-R188-FC-001 (FK child, GDPR multi-index & scheduler covering indexes + canonical expiry)
//!   2. CONC-R188-FC-002 (Disjoint webhook ownership, zero-temp-sort UNION ALL & SQL backoff tiering)
//!   3. MEM-R188-FC-003 (Dual security/access cleanup, native-bridge try/catch+pagehide & .chunks(4) fanouts)
//!   4. MOB-R188-FC-004 (Android BridgeRouter SupervisorJob/batch allowlist, Vision finally close/recycle & MainActivity onDestroy)
//!   5. PERF-R188-FC-005 (Android HealthConnect parallel async reads & consent_expiration zero per-tick raw PRAGMA DDL)

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round188_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if check_sql_and_js_r188(ctx, findings) || check_kotlin_r188(ctx, findings) {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r188_scheduler_and_expiry(ctx, prod, findings);
        check_rust_r188_cleanup_and_fanout(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sql_and_js_r188(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r188_fc/unified_schema.sql"))
        && ctx
            .raw
            .contains("CREATE TABLE IF NOT EXISTS step_up_auth_requests")
        && (!ctx.raw.contains("idx_step_up_auth_requests_audit_event_id")
            || !ctx.raw.contains("idx_audit_events_type_created_ip")
            || !ctx.raw.contains("idx_in_app_notifications_user_created")
            || !ctx.raw.contains("idx_consents_status_dt_expires")
            || !ctx.raw.contains("idx_payments_settlement_status_date"))
    {
        emit(
            ctx,
            findings,
            "DB-R188-FC-001",
            Severity::High,
            "unified_schema.sql must define all FK child, GDPR multi-index, and scheduler covering indexes",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/native-bridge.js")
        || ctx.norm.contains("r188_fc/native_bridge.js"))
        && ctx.raw.contains("export function callNative")
        && (!ctx.raw.contains("cleanupPendingBridgeRequests") || !ctx.raw.contains("pagehide"))
    {
        emit(
            ctx,
            findings,
            "MEM-R188-FC-003",
            Severity::High,
            "native-bridge.js must guard callNative postMessage with try/catch and clear pending timers on pagehide",
        );
        return true;
    }
    false
}

fn check_kotlin_r188(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("bridge/BridgeRouter.kt")
        || ctx.norm.contains("r188_fc/BridgeRouter.kt"))
        && ctx.raw.contains("class BridgeRouter")
        && (!ctx.raw.contains("SupervisorJob()")
            || !ctx.raw.contains("fun close()")
            || !ctx.raw.contains("MAX_BATCH_REQUESTS")
            || !ctx.raw.contains("subRequest.method !in allowedMethods")
            || !ctx.raw.contains("Nested bridge.batch"))
    {
        emit(
            ctx,
            findings,
            "MOB-R188-FC-004",
            Severity::High,
            "BridgeRouter.kt must use SupervisorJob, expose close(), enforce allowlist, and reject nested/oversized bridge.batch",
        );
        return true;
    }
    if (ctx.norm.ends_with("vision/VisionService.kt")
        || ctx.norm.contains("r188_fc/VisionService.kt"))
        && ctx.raw.contains("TextRecognition.getClient")
        && ((!ctx.raw.contains("finally {") && !ctx.raw.contains("addOnCompleteListener"))
            || !ctx.raw.contains("bitmap.recycle()"))
    {
        emit(
            ctx,
            findings,
            "MOB-R188-FC-004",
            Severity::High,
            "VisionService.kt must close TextRecognizer and recycle Bitmap inside a finally block",
        );
        return true;
    }
    if (ctx.norm.ends_with("app/MainActivity.kt") || ctx.norm.contains("r188_fc/MainActivity.kt"))
        && ctx.raw.contains("class MainActivity")
        && (!ctx.raw.contains("override fun onDestroy()")
            || !ctx.raw.contains("bridgeRouter.close()")
            || !ctx.raw.contains("webView.destroy()"))
    {
        emit(
            ctx,
            findings,
            "MOB-R188-FC-004",
            Severity::High,
            "MainActivity.kt must override onDestroy() to close bridgeRouter and detach/destroy WebView",
        );
        return true;
    }
    if (ctx.norm.ends_with("health/HealthConnectManager.kt")
        || ctx.norm.contains("r188_fc/HealthConnectManager.kt"))
        && ctx.raw.contains("suspend fun getDecisionFitnessSnapshot")
        && (!ctx.raw.contains("coroutineScope {") || !ctx.raw.contains("async { readSleep"))
    {
        emit(
            ctx,
            findings,
            "PERF-R188-FC-005",
            Severity::Medium,
            "HealthConnectManager.kt must execute getDecisionFitnessSnapshot and getEnergyBudget reads concurrently via coroutineScope/async",
        );
        return true;
    }
    false
}

fn check_rust_r188_scheduler_and_expiry(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/webhook_processor.rs")
        || ctx.norm.contains("r188_fc/webhook_processor.rs"))
        && (prod.contains("claim_pending_events") || prod.contains("CLAIM_PENDING_EVENTS_SQL"))
        && (!prod.contains("'-86400 seconds'") || !prod.contains("UNION ALL"))
    {
        emit(
            ctx,
            findings,
            "CONC-R188-FC-002",
            Severity::High,
            "webhook_processor.rs must enforce exponential backoff tiers ('-86400 seconds') and UNION ALL without temp sort",
        );
        return;
    }
    if (ctx.norm.ends_with("scheduler/src/jobs/webhook_retry.rs")
        || ctx.norm.contains("r188_fc/webhook_retry.rs"))
        && prod.contains("collect_retry_candidates")
        && !prod.contains("'-86400 seconds'")
    {
        emit(
            ctx,
            findings,
            "CONC-R188-FC-002",
            Severity::High,
            "webhook_retry.rs must evaluate exponential backoff tiers in SQL to prevent 24h head-of-line starvation",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/security_response/impls.rs")
        || ctx.norm.contains("r188_fc/security_response_impls.rs"))
        && prod.contains("FROM ip_blocks")
        && prod.contains("WHERE expires_at < ?")
    {
        emit(
            ctx,
            findings,
            "DB-R188-FC-001",
            Severity::High,
            "security_response ip_blocks expiry must normalize with datetime(expires_at) <= datetime(?)",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/consent_expiration.rs")
        || ctx.norm.contains("r188_fc/consent_expiration.rs"))
        && prod.contains("consents")
        && (prod.contains("PRAGMA table_info") || !prod.contains("datetime(expires_at)"))
    {
        emit(
            ctx,
            findings,
            "PERF-R188-FC-005",
            Severity::Medium,
            "consent_expiration.rs must avoid raw PRAGMA table_info ticks and compare datetime(expires_at)",
        );
    }
}

fn check_rust_r188_cleanup_and_fanout(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r188_fc/app_main.rs"))
        && prod.contains("run_ephemeral_maintenance_tick")
        && (!prod.contains("get_security_service()") || !prod.contains("get_access_tracker()"))
    {
        emit(
            ctx,
            findings,
            "MEM-R188-FC-003",
            Severity::High,
            "run_ephemeral_maintenance_tick must invoke both SecurityEventService::cleanup and AccessTracker::cleanup",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/staging_publications/orcid.rs")
        || ctx
            .norm
            .ends_with("plaid/link/exchange_token/handlers/helpers.rs")
        || ctx.norm.ends_with("workflow_runner/impls/actions.rs")
        || ctx.norm.ends_with("consumer/pages/applications.rs")
        || ctx.norm.ends_with("auth/handlers/logout/handlers.rs")
        || ctx.norm.ends_with("app/src/routes/native_health_proxy.rs")
        || ctx.norm.contains("r188_fc/bounded_fanout.rs"))
        && (prod.contains("join_all(") || prod.contains("try_join_all("))
        && !prod.contains(".chunks(4)")
        && !prod.contains("take(4)")
        && !prod.contains("0..4")
    {
        emit(
            ctx,
            findings,
            "MEM-R188-FC-003",
            Severity::High,
            "User and workflow fan-out sites must bound join_all/try_join_all concurrency to <= 4",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r188_fc_rules_negative_probes() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &pallets).expect("ctx");
            let mut out = Vec::new();
            super::check_round188_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r188_fc/security_response_impls.rs",
            "async fn cleanup_expired_ip_blocks(c: &Conn) { c.execute(\"DELETE FROM ip_blocks WHERE expires_at < ?\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DB-R188-FC-001"));
        assert!(run(
            "r188_fc/webhook_processor.rs",
            "async fn claim_pending_events() { let s = \"SELECT id FROM webhook_events WHERE status = 'failed'\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "CONC-R188-FC-002"));
        assert!(run(
            "r188_fc/bounded_fanout.rs",
            "async fn load(items: Vec<i32>) { let _ = futures::future::join_all(items.into_iter().map(|_| async {})).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MEM-R188-FC-003"));
        assert!(run(
            "r188_fc/VisionService.kt",
            "class VisionService { fun scan() { val r = TextRecognition.getClient(o); r.close() } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOB-R188-FC-004"));
        assert!(run(
            "r188_fc/consent_expiration.rs",
            "async fn run(c: &Conn) { let _ = c.query(\"PRAGMA table_info('consents')\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PERF-R188-FC-005"));
    }
}
