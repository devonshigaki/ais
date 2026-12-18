//! Round-176-FC boundary rules:
//!   1. SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001
//!   2. BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002
//!   3. BATCH-SHRED-CHECK-NO-NEGATIVE-CACHE-R176-FC-003
//!   4. SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round176_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_sim = ctx.pallets.contains(&PalletKind::Research);
    if !is_fc && !is_sim {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_conn_exclusive_lease_r176(ctx, prod, findings);
        check_bounded_async_audit_r176(ctx, prod, findings);
        check_batch_shred_no_neg_cache_r176(ctx, prod, findings);
    }
    if is_fc || is_sim {
        check_sim_wake_and_bounded_stores_r176(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_conn_exclusive_lease_r176(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("shared-wiring/src/conn_cache.rs")
        || ctx.norm.contains("r176_fc/conn_cache.rs"))
        && (prod.contains("conn.clone()")
            || !prod.contains("is_autocommit")
            || !prod.contains("PooledHardenedConnection"))
    {
        emit(
            ctx,
            findings,
            "SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001",
            Severity::Critical,
            "conn_cache must hand out exclusive PooledHardenedConnection leases and guard checkin with is_autocommit() (never clone shared sqlite3* handles)",
        );
        return;
    }
    if (ctx.norm.ends_with("mcp/src/db/mod.rs") || ctx.norm.contains("r176_fc/mcp_db.rs"))
        && prod.contains("connect_hardened(&")
    {
        emit(
            ctx,
            findings,
            "SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001",
            Severity::High,
            "MCP DB hardened_conn must reuse pooled leases via connect_hardened_arc",
        );
    }
}

fn check_bounded_async_audit_r176(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("share_access_log/mod.rs")
        || ctx.norm.ends_with("share_access_log/port.rs")
        || ctx.norm.contains("r176_fc/share_access_log.rs"))
        && (super::extract_all_rust_fn_spans(prod, None, "spawn_blockchain_anchor")
            .into_iter()
            .chain(super::extract_all_rust_fn_spans(
                prod,
                None,
                "log_provider_verification",
            ))
            .any(|b| b.contains("tokio::spawn") && b.contains("build_default(")))
    {
        emit(
            ctx,
            findings,
            "BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002",
            Severity::High,
            "LibSqlShareAccessLogRepo must reuse struct-stored reqwest::Client and bound spawns with Semaphore instead of calling build_default inside tokio::spawn",
        );
        return;
    }
    if (ctx.norm.ends_with("audit_logger/storage.rs")
        || ctx.norm.contains("r176_fc/audit_storage.rs"))
        && (!prod.contains("mpsc::channel") || !prod.contains("TrySendError::Full"))
    {
        emit(
            ctx,
            findings,
            "BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002",
            Severity::Critical,
            "audit_logger/storage must use bounded mpsc::channel worker pool with inline fallback (never drop PII audit events under CWE-778)",
        );
    }
}

fn check_batch_shred_no_neg_cache_r176(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("api/src/routes/data_plane.rs")
        || ctx.norm.contains("r176_fc/api_data_plane.rs"))
        && prod.contains("pre_resolve_tenant_deks")
        && !prod.contains("batch_check_shredded_vaults")
    {
        emit(
            ctx,
            findings,
            "BATCH-SHRED-CHECK-NO-NEGATIVE-CACHE-R176-FC-003",
            Severity::Critical,
            "api data_plane pre_resolve_tenant_deks must use authoritative chunked batch_check_shredded_vaults (no N+1 SQL loop or negative shred cache)",
        );
    }
}

fn check_sim_wake_and_bounded_stores_r176(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("sim-service/src/live/endpoints.rs")
        || ctx.norm.contains("r176_fc/sim_live_endpoints.rs"))
        && prod.contains("pub async fn live_stream")
        && !prod.contains("wake_on_viewer_connect")
    {
        emit(
            ctx,
            findings,
            "SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004",
            Severity::High,
            "sim-service live_stream SSE handler must invoke wake_on_viewer_connect() so passive viewers never stall on standby",
        );
        return;
    }
    if (ctx.norm.ends_with("sim-service/src/health/collector.rs")
        || ctx.norm.contains("r176_fc/sim_health_collector.rs"))
        && (prod.contains("alerts_guard.remove(0)") || !prod.contains("VecDeque"))
    {
        emit(
            ctx,
            findings,
            "SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004",
            Severity::High,
            "sim-service HealthCollector must use bounded VecDeque with pop_front() instead of O(N) Vec::remove(0)",
        );
    }
}
