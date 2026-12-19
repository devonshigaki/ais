//! Round-177-FC boundary rules:
//!   1. CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001
//!   2. AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002
//!   3. OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003
//!   4. MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round177_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    check_sim_manifest_and_workspace_r177(ctx, is_fc, is_sim, findings);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_fc {
        check_audit_chain_atomic_and_no_deadlock_r177(ctx, prod, findings);
        check_outbox_split_lease_and_fanout_r177(ctx, prod, findings);
    }
    if is_fc || is_sim {
        check_mcp_chunk_and_sim_vecdeque_r177(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sim_manifest_and_workspace_r177(
    ctx: &RoundScanCtx<'_>,
    is_fc: bool,
    is_sim: bool,
    findings: &mut Vec<Finding>,
) {
    let is_sim_manifest = (is_sim && ctx.norm == "ais.yaml" && ctx.raw.contains("- \"apps\""))
        || ctx.norm.ends_with("simulator/ais.yaml")
        || ctx.norm.contains("r177_fc/sim_ais.yaml");
    if is_sim_manifest && !ctx.raw.contains("- \"research\"") {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001",
            Severity::Critical,
            "Standalone simulator ais.yaml must enable the 'research' pallet alongside 'core'",
        );
        return;
    }
    let is_research_cargo =
        (is_sim && ctx.norm == "Cargo.toml" && ctx.raw.contains("rust_trust_suite"))
            || ctx.norm.ends_with("research/Cargo.toml")
            || ctx.norm.contains("r177_fc/research_cargo.toml");
    if is_research_cargo && ctx.raw.contains("\"simulator\"") {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001",
            Severity::High,
            "research/Cargo.toml must not reference relocated 'simulator' in workspace exclude",
        );
        return;
    }
    if is_fc
        && ((ctx.norm.ends_with("scripts/sync-foundations.sh")
            && ctx.raw.contains("verify_isolation"))
            || ctx.norm.contains("r177_fc/sync_foundations.sh"))
        && !ctx.raw.contains("verify_sim_isolation")
    {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001",
            Severity::High,
            "sync-foundations.sh must verify standalone simulator isolation",
        );
    }
}

fn check_audit_chain_atomic_and_no_deadlock_r177(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("domain/blockchain/helpers.rs")
        || ctx.norm.contains("r177_fc/blockchain_helpers.rs"))
        && prod.contains("fn calculate_data_hash")
        && (!prod.contains("BTreeMap") || !prod.contains("canonicalize_json_value"))
    {
        emit(
            ctx,
            findings,
            "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002",
            Severity::Critical,
            "calculate_data_hash must canonicalize JSON object keys via BTreeMap so HashMap iteration never breaks audit integrity",
        );
        return;
    }
    if (ctx.norm.ends_with("db/audit_trail/crud.rs") || ctx.norm.contains("r177_fc/audit_crud.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "create")
            .into_iter()
            .any(|b| b.contains("acquire_connection") && b.contains("self.find_by_id("))
    {
        emit(
            ctx,
            findings,
            "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002",
            Severity::Critical,
            "LibSqlAuditTrailRepo::create must not hold an outer pooled connection across self.find_by_id() (Coffman pool deadlock)",
        );
        return;
    }
    if (ctx.norm.ends_with("db/audit_trail/repo.rs") || ctx.norm.contains("r177_fc/audit_repo.rs"))
        && prod.contains("verify_chain_integrity")
        && (!prod.contains("append_chained_audit")
            || !prod.contains("TransactionBehavior::Immediate")
            || !prod.contains("calculate_chain_hash"))
    {
        emit(
            ctx,
            findings,
            "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002",
            Severity::Critical,
            "LibSqlAuditTrailRepo must serialize append_chained_audit via TransactionBehavior::Immediate and verify calculate_chain_hash()",
        );
    }
}

fn check_outbox_split_lease_and_fanout_r177(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("services/outbox_relay.rs")
        || ctx.norm.contains("r177_fc/outbox_relay.rs"))
        && prod.contains("BlockchainAnchorPublisher")
        && (!prod.contains("seal_and_anchor_tip_pool")
            || super::extract_all_rust_fn_spans(prod, Some("BlockchainAnchorPublisher"), "deliver")
                .into_iter()
                .chain(super::extract_all_rust_fn_spans(
                    prod,
                    Some("BlockchainAnchorPublisher"),
                    "deliver_vault_snapshot",
                ))
                .any(|b| b.matches("pool.get_connection()").count() < 2))
    {
        emit(
            ctx,
            findings,
            "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003",
            Severity::Critical,
            "outbox_relay must drop pooled DB permits before external blockchain.create_hash RPCs (split-lease phase separation)",
        );
        return;
    }
    if (ctx.norm.ends_with("shared-wiring/src/conn_cache.rs")
        || ctx.norm.contains("r177_fc/conn_cache.rs"))
        && !prod.contains("MAX_IDLE_CONN_AGE")
    {
        emit(
            ctx,
            findings,
            "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003",
            Severity::High,
            "conn_cache must evict idle pooled connections older than MAX_IDLE_CONN_AGE to avoid stale Hrana server streams",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/admin/handlers.rs")
        || ctx.norm.contains("r177_fc/admin_handlers.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "plaid_backfill")
            .into_iter()
            .any(|b| b.contains("join_all(") || !b.contains("for_each_concurrent"))
    {
        emit(
            ctx,
            findings,
            "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003",
            Severity::High,
            "plaid_backfill must use single-flight guard and bounded for_each_concurrent instead of unbounded join_all",
        );
        return;
    }
    if (ctx.norm.ends_with("services/sync_orchestrator.rs")
        || ctx.norm.ends_with("confirmation/manager.rs")
        || ctx.norm.ends_with("report_service/linkedin.rs")
        || ctx.norm.contains("r177_fc/pooled_ddl.rs"))
        && prod.contains("shared_wiring::connect_hardened(")
    {
        emit(
            ctx,
            findings,
            "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003",
            Severity::High,
            "Hot-path DB callers in SyncOrchestrator, ConfirmationManager, and ReportService must use connect_hardened_arc",
        );
    }
}

fn check_mcp_chunk_and_sim_vecdeque_r177(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("mcp/src/privacy.rs") || ctx.norm.contains("r177_fc/mcp_privacy.rs"))
        && prod.contains("sanitize_and_validate_cohort")
        && !prod.contains("MAX_MCP_COHORT_SIZE")
    {
        emit(
            ctx,
            findings,
            "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004",
            Severity::High,
            "sanitize_and_validate_cohort must enforce MAX_MCP_COHORT_SIZE in release builds",
        );
        return;
    }
    if (ctx.norm.ends_with("mcp/src/db/mod.rs") || ctx.norm.contains("r177_fc/mcp_db_chunk.rs"))
        && prod.contains("compute_cohort_aggregate")
        && !prod.contains("subjects.chunks(")
    {
        emit(
            ctx,
            findings,
            "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004",
            Severity::High,
            "compute_cohort_aggregate must partition subjects into bounded chunks via subjects.chunks(...) to stay well below SQLite bind/expr limits",
        );
        return;
    }
    if (ctx.norm.ends_with("sim-service/src/live/types.rs")
        || ctx.norm.ends_with("sim-service/src/live.rs")
        || ctx.norm.ends_with("audit_logger/filters.rs")
        || ctx.norm.contains("r177_fc/sim_vecdeque.rs"))
        && (prod.contains("frames.remove(0)")
            || prod.contains("hist.remove(0)")
            || prod.contains("ips.remove(0)")
            || prod.contains("user_types.remove(0)"))
    {
        emit(
            ctx,
            findings,
            "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004",
            Severity::High,
            "Bounded rolling buffers (LiveSimulationState, AiFrameBuffer, AccessTracker) must use VecDeque::pop_front() instead of O(N) Vec::remove(0)",
        );
    }
}
