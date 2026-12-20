//! Round-187-FC boundary rules:
//!   1. X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001
//!   2. TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002
//!   3. SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003
//!   4. COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004
//!   5. BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005

use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round187_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if check_sql_and_js_r187(ctx, findings) || check_swift_r187(ctx, findings) {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r187_leases_and_cleanup(ctx, prod, findings);
        check_rust_r187_pool_and_fanout(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sql_and_js_r187(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r187_fc/unified_schema.sql"))
        && ctx.raw.contains("CREATE TABLE IF NOT EXISTS outbox")
        && (!ctx.raw.contains("idx_outbox_unpublished_created_lease")
            || !ctx.raw.contains("idx_integrity_anchor_log_status_id")
            || !ctx.raw.contains("idx_rate_limit_events_dt_created")
            || !ctx.raw.contains("idx_x402_inflight_leases_dt_expires"))
    {
        emit(
            ctx,
            findings,
            "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002",
            Severity::High,
            "unified_schema.sql must define daemon covering & TTL expression indexes",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/pages/security-dashboard.js")
        || ctx.norm.contains("r187_fc/security_dashboard.js"))
        && ctx.raw.contains("new EventSource")
        && (!ctx.raw.contains(".close()") || !ctx.raw.contains("reconnectTimer"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005",
            Severity::High,
            "security-dashboard.js must call EventSource.close() and deduplicate reconnectTimer",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/embed-overlay-runtime.js")
        || ctx.norm.contains("r187_fc/embed_overlay.js"))
        && ctx.raw.contains("function startOAuthFlow")
        && !ctx.raw.contains("cleanupOAuthFlow")
    {
        emit(
            ctx,
            findings,
            "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005",
            Severity::High,
            "embed-overlay-runtime.js must tear down BroadcastChannel/message listeners via cleanupOAuthFlow",
        );
        return true;
    }
    false
}

fn check_swift_r187(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("Capabilities/Vision/VisionService.swift")
        || ctx.norm.contains("r187_fc/VisionService.swift"))
        && ctx.raw.contains("func scanUniversalDocument")
        && !ctx.raw.contains("performOCRRequests")
    {
        emit(
            ctx,
            findings,
            "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005",
            Severity::Medium,
            "VisionService.swift must batch OCR passes in a single detached VNImageRequestHandler.perform",
        );
        return true;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r187_fc/BridgeHandler.swift"))
        && ctx.raw.contains("func handleBatch")
        && (!ctx.raw.contains("Nested bridge.batch") || !ctx.raw.contains("items.count <= 32"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005",
            Severity::High,
            "BridgeHandler.swift handleBatch must reject nested bridge.batch and bound concurrency",
        );
        return true;
    }
    false
}

fn check_rust_r187_leases_and_cleanup(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("middleware/x402/handlers/core.rs")
        || ctx.norm.contains("r187_fc/x402_core.rs"))
        && prod.contains("struct DurableX402Lease")
        && !prod.contains("impl Drop for DurableX402Lease")
    {
        emit(
            ctx,
            findings,
            "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001",
            Severity::Critical,
            "DurableX402Lease must implement Drop to clean up aborted x402_inflight_leases",
        );
        return;
    }
    if (ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r187_fc/app_main.rs"))
        && prod.contains("webhook_broadcast")
        && (!prod.contains("RecvError::Lagged") || !prod.contains("delete_expired_signals"))
    {
        emit(
            ctx,
            findings,
            "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001",
            Severity::High,
            "app/src/main.rs must handle RecvError::Lagged and reap share_signals/notifications",
        );
        return;
    }
    if (ctx.norm.ends_with("workers/ttl_cleanup/src/operations.rs")
        || ctx.norm.contains("r187_fc/ttl_ops.rs"))
        && prod.contains("struct LibSqlCleanupOperations")
        && (!prod.contains("x402_inflight_leases")
            || !prod.contains("share_signals")
            || !prod.contains("webhook_events"))
    {
        emit(
            ctx,
            findings,
            "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002",
            Severity::High,
            "LibSqlCleanupOperations must prune x402_inflight_leases, share_signals, notifications, and 30d webhook_events",
        );
    }
}

fn check_rust_r187_pool_and_fanout(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ((ctx.norm.contains("apps/product/scheduler/src/jobs/")
        && !ctx.norm.ends_with("jobs/mod.rs"))
        || ctx.norm.contains("r187_fc/scheduler_job.rs"))
        && prod.contains("resolve_conn(")
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003",
            Severity::High,
            "Scheduler jobs must use resolve_pooled_conn/resolve_cleanup_conn instead of unpooled resolve_conn",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("app/src/services/protocol_db_adapter.rs")
        || ctx.norm.contains("r187_fc/protocol_db_adapter.rs"))
        && prod.contains("struct LibsqlDatabase")
        && !prod.contains("connect_hardened_arc")
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003",
            Severity::High,
            "protocol_db_adapter LibsqlDatabase must use shared_wiring::connect_hardened_arc",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("engine/src/usecases/cost_attribution.rs")
        || ctx
            .norm
            .ends_with("engine/src/usecases/workflow_runner/impls/mod.rs")
        || ctx.norm.ends_with("staging/src/staging/sweep.rs")
        || ctx.norm.ends_with("uspto/handlers/helpers.rs")
        || ctx.norm.ends_with("publications/handlers/enrichment.rs")
        || ctx.norm.contains("r187_fc/bounded_fanout.rs"))
        && (prod.contains("join_all(") || prod.contains("try_join_all("))
        && !prod.contains(".chunks(")
    {
        let spans = extract_all_rust_fn_spans(prod, None, "accumulate_cohort_metrics");
        if spans.is_empty() || spans.iter().any(|s| !s.contains(".chunks(")) {
            emit(
                ctx,
                findings,
                "COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004",
                Severity::High,
                "Cohort, workflow, sweep, USPTO, and enrichment fan-outs must bound concurrency with .chunks(4)",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r187_fc_rules_negative_probes() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &pallets).expect("ctx");
            let mut out = Vec::new();
            super::check_round187_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r187_fc/x402_core.rs",
            "struct DurableX402Lease { proof_key: String }\n"
        )
        .iter()
        .any(|f| f.rule_code == "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001"));
        assert!(run(
            "r187_fc/ttl_ops.rs",
            "pub struct LibSqlCleanupOperations { conn: () }\n"
        )
        .iter()
        .any(|f| f.rule_code == "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002"));
        assert!(run(
            "r187_fc/scheduler_job.rs",
            "async fn run() { let _ = super::resolve_conn(db, None).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003"));
        assert!(run(
            "r187_fc/bounded_fanout.rs",
            "async fn accumulate_cohort_metrics(dids: &[String]) { let _ = futures::future::try_join_all(dids.iter()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004"));
        assert!(run(
            "r187_fc/security_dashboard.js",
            "function connectEventStream() { const es = new EventSource('/stream'); setTimeout(connectEventStream, 5000); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005"));
    }
}
