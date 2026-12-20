use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w79_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("crates/ais-core/src/structure.rs")
        || ctx.norm.ends_with("/w79/structure.rs"))
        && prod.contains("fn check_unauthorized_scripts")
        && !prod.contains("is_sovereign_managed_root")
    {
        emit_w79(
            ctx,
            findings,
            "AIS-EXTERNAL-OSS-ZERO-HOUSE-POLICY-BLEED-001",
            Severity::High,
            "structure.rs check_unauthorized_scripts must gate RUST-FIRST-001 on is_sovereign_managed_root",
        );
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w79_srv(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w79_agents(ctx, prod, findings);
    }
}

fn check_w79_srv(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w79/disk_healer.rs"))
        && prod.contains("fn poll_hdd_smart")
        && !prod.contains("!std::path::Path::new(dev).exists()")
    {
        emit_w79(
            ctx,
            findings,
            "ARCHIVE-SSD-FAILOVER-OFFLINE-SPINDLE-001",
            Severity::High,
            "disk_healer.rs poll_hdd_smart must skip offlined/absent ARCHIVE_HDD_BY_ID device nodes",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/cold_vault.rs")
        || ctx.norm.ends_with("/w79/cold_vault.rs"))
        && prod.contains("fn check_archive_smart_circuit_breaker")
        && !prod.contains("ARCHIVE_HDD_BY_ID).exists()")
    {
        emit_w79(
            ctx,
            findings,
            "ARCHIVE-SSD-FAILOVER-OFFLINE-SPINDLE-001",
            Severity::High,
            "cold_vault.rs check_archive_smart_circuit_breaker must allow SSD failover when ARCHIVE_HDD_BY_ID is offlined",
        );
    }
}

fn check_w79_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.ends_with("/w79/research_gov.rs"))
        && prod.contains("fn fetch_nws_weather_alerts")
        && (!prod.contains("status=actual&message_type=alert") || !prod.contains("\"@graph\""))
    {
        emit_w79(
            ctx,
            findings,
            "NWS-ALERTS-ACTIVE-FILTERED-LDJSON-001",
            Severity::High,
            "research_gov.rs fetch_nws_weather_alerts must filter active alerts via status=actual&message_type=alert and parse LD+JSON @graph",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_crm.rs")
        || ctx.norm.ends_with("/w79/secretary_crm.rs"))
        && (prod.contains("fn cleanup_crm_tasks_and_reports_detailed")
            || prod.contains("fn cleanup_crm_tasks_and_reports_with_protected"))
        && (!prod.contains("RateLimited")
            || !prod.contains("derive_manual_task_title_from_body")
            || !prod.contains("limit=50"))
    {
        emit_w79(
            ctx,
            findings,
            "CRM-CLEANUP-DELETE-FIRST-429-AWARE-001",
            Severity::High,
            "secretary_crm.rs cleanup must use limit=50, RateLimited abort, and derive_manual_task_title_from_body backfill",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/crm_hygiene.rs")
        || ctx.norm.ends_with("/w79/crm_hygiene.rs"))
        && prod.contains("fn reconcile_crm_self_cleanup")
        && (!prod.contains("cleanup_crm_tasks_and_reports_detailed")
            || !prod.contains("deleted_count == 0 && !hit_rate_limit"))
    {
        emit_w79(
            ctx,
            findings,
            "CRM-CLEANUP-DELETE-FIRST-429-AWARE-001",
            Severity::High,
            "crm_hygiene.rs reconcile_crm_self_cleanup must only latch 6h cooldown when deleted_count == 0 && !hit_rate_limit",
        );
    }
}

fn emit_w79(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
