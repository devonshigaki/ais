use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w104_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w104_srv_edge(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w104_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w104_agents_rust(ctx, prod, findings);
        }
    }
    if ctx.norm.ends_with("crates/ais-core/src/cache.rs") {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if !prod.contains("opportunities.rs") || !prod.contains("clean_separation_w104.rs") {
                emit_w104(
                    ctx,
                    findings,
                    "AIS-LAYER-CACHE-SELF-INVALIDATION-001",
                    Severity::High,
                    "ais-core/src/cache.rs must hash opportunities.rs and clean_separation_w104.rs",
                );
            }
        }
    }
}

fn check_w104_srv_edge(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || !ctx.raw.contains("class SovereignEpochCoordinator")
    {
        return;
    }
    let missing_idx = !ctx.raw.contains("idx_buffered_webhooks_active_id")
        || !ctx.raw.contains("idx_buffered_webhooks_dlq_id")
        || !ctx.raw.contains("idx_buffered_webhooks_dlq_created")
        || !ctx.raw.contains("idx_unseal_audit_throttle");
    let bound_param_partial =
        ctx.raw.contains("WHERE attempts < ?") || ctx.raw.contains("WHERE attempts >= ?");
    if missing_idx || bound_param_partial {
        emit_w104(
            ctx,
            findings,
            "EDGE-DO-PARTIAL-INDEX-LITERAL-001",
            Severity::Critical,
            "failover-worker.js must maintain partial/covering DO indexes with literal MAX_WEBHOOK_ATTEMPTS",
        );
    }
    if !ctx.raw.contains("inflightCoordRefresh") || !ctx.raw.contains("gcp_pg_dirty") {
        emit_w104(
            ctx,
            findings,
            "EDGE-DO-SINGLEFLIGHT-AND-SURFACE-DIRTY-001",
            Severity::High,
            "failover-worker.js must coalesce DO /state refreshes and track per-surface gcp_pg_dirty",
        );
    }
}

fn check_w104_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-gcp-promoter/src/gcp.rs")
        && prod.contains("fn route_pg_dump_line")
    {
        let bad_copy = !prod.contains("in_copy_block") || !prod.contains("is_pg_copy_terminator");
        let bad_upload = !prod.contains("fn gcs_upload_file")
            || prod.contains("fs::read(&db_path)")
            || prod.contains("fs::read(slice_path)");
        let missing_cal_or_dirty = !prod.contains("\"freshcredit-cal\", \"cal-com\"")
            || !prod.contains("\"postgres_dirty\": postgres_dirty");
        if bad_copy || bad_upload || missing_cal_or_dirty {
            emit_w104(
                ctx,
                findings,
                "PROMOTER-COPY-STATEFUL-AND-STREAM-UPLOAD-001",
                Severity::Critical,
                "promoter gcp.rs must track in_copy_block, stream uploads via gcs_upload_file, warm cal-com, and emit postgres_dirty",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/verify.rs")
        && prod.contains("let _ = verify_hourly_only()")
    {
        emit_w104(
            ctx,
            findings,
            "DR-VERIFY-HOURLY-PROPAGATION-AND-SHM-CAP-001",
            Severity::Critical,
            "dr/verify.rs must propagate verify_hourly_only()? errors",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/pitr.rs")
        && prod.contains("pub fn stage_off_raid_pitr_wals")
        && (!prod.contains("MAX_PITR_WAL_STAGE_BYTES") || !prod.contains("statvfs"))
    {
        emit_w104(
            ctx,
            findings,
            "DR-VERIFY-HOURLY-PROPAGATION-AND-SHM-CAP-001",
            Severity::Critical,
            "dr/pitr.rs must bound staged PITR WAL bytes with MAX_PITR_WAL_STAGE_BYTES and statvfs",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs")
        && prod.contains("fn reconcile_sqld_from_gcs_manifest")
        && !prod.contains("validate_failback_manifest_postgres_clean")
    {
        emit_w104(
            ctx,
            findings,
            "DR-VERIFY-HOURLY-PROPAGATION-AND-SHM-CAP-001",
            Severity::Critical,
            "psi.rs must enforce validate_failback_manifest_postgres_clean()",
        );
    }
}

fn check_w104_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-core/src/outbox.rs")
        && prod.contains("CREATE TABLE IF NOT EXISTS publish_outbox")
        && (!prod.contains("idx_publish_outbox_due")
            || !prod.contains("PRAGMA temp_store=MEMORY")
            || !prod.contains("PRAGMA synchronous=NORMAL")
            || !prod.contains("PRAGMA query_only=ON"))
    {
        emit_w104(
            ctx,
            findings,
            "AGENT-SQLITE-WAL-CONCURRENCY-AND-COVERING-IDX-001",
            Severity::High,
            "agent-core outbox.rs must maintain idx_publish_outbox_due, WAL synchronous=NORMAL/temp_store=MEMORY, and query_only=ON reader pool",
        );
    }
    if ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        && prod.contains("CREATE TABLE IF NOT EXISTS crm_entity_index")
        && (!prod.contains("idx_crm_idx_email_cov")
            || !prod.contains("idx_crm_idx_domain_cov")
            || !prod.contains("idx_crm_idx_brand_dom_cov")
            || !prod.contains("idx_crm_idx_type_updated"))
    {
        emit_w104(
            ctx,
            findings,
            "AGENT-SQLITE-WAL-CONCURRENCY-AND-COVERING-IDX-001",
            Severity::High,
            "agent-core cell_store.rs must maintain covering indexes (email_cov, domain_cov, brand_dom_cov, type_updated)",
        );
    }
}

fn emit_w104(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
