use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w93_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w93_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w93_agents_rust(ctx, prod, findings);
    }
}

fn check_w93_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w93/disk_healer.rs"))
        && prod.contains("PRO_SSD_BY_ID")
        && !prod.contains("NVME_VAULT_BY_ID")
    {
        emit_w93(
            ctx,
            findings,
            "SRV-NVME-SMART-AND-FAULT-TREE-COVERAGE-001",
            Severity::High,
            "disk_healer.rs must define NVME_VAULT_BY_ID outside L2-fencing SSD_BY_IDS",
        );
    }
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/hw_reliability.rs")
        || ctx.norm.ends_with("/w93/hw_reliability.rs"))
        && prod.contains("fn query_live_smart_inputs")
        && prod.contains("ata_smart_attributes")
        && !prod.contains("nvme_smart_health_information_log")
    {
        emit_w93(
            ctx,
            findings,
            "SRV-NVME-SMART-AND-FAULT-TREE-COVERAGE-001",
            Severity::High,
            "hw_reliability.rs::query_live_smart_inputs must parse nvme_smart_health_information_log",
        );
    }
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || ctx.norm.ends_with("/w93/chassis_vault.rs"))
        && prod.contains("fn apply_nvme_option_c_bind_mounts")
    {
        for span in extract_all_rust_fn_spans(prod, None, "apply_nvme_option_c_bind_mounts") {
            if !span.contains("nvme_mount_sentinel_allows_bind") {
                emit_w93(
                    ctx,
                    findings,
                    "SRV-BIND-MOUNT-SHADOW-SENTINEL-001",
                    Severity::High,
                    "chassis_vault.rs::apply_nvme_option_c_bind_mounts must use nvme_mount_sentinel_allows_bind",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w93/cgroups.rs"))
        && prod.contains("fn run_burst_cache_reclaim_loop")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_burst_cache_reclaim_loop") {
            if !span.contains("reclaim_kubepods_file_cache_in") {
                emit_w93(
                    ctx,
                    findings,
                    "SRV-KUBEPODS-POST-BACKUP-CACHE-RECLAIM-001",
                    Severity::High,
                    "cgroups.rs::run_burst_cache_reclaim_loop must call reclaim_kubepods_file_cache_in",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || ctx.norm.ends_with("/w93/steward.rs"))
        && prod.contains("fn summarize_journal_errors")
    {
        for span in extract_all_rust_fn_spans(prod, None, "summarize_journal_errors") {
            if !span.contains("pam_unix(") || !span.contains("session closed") {
                emit_w93(
                    ctx,
                    findings,
                    "SRV-STEWARD-PAM-NO-FALSE-ALARM-001",
                    Severity::Medium,
                    "steward.rs::summarize_journal_errors must filter benign pam_unix session open/close lines",
                );
                return;
            }
        }
    }
}

fn check_w93_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-harness/src/lib.rs") || ctx.norm.ends_with("/w93/lib.rs"))
        && prod.contains("pub enum ModelEscalationTier")
        && (!prod.contains("skip_unconfigured_macbook_tier")
            || !prod.contains("Self::Gemini4Carbon => None"))
    {
        emit_w93(
            ctx,
            findings,
            "AGENT-WATERFALL-CARBON-TERMINAL-AND-TOURNAMENT-001",
            Severity::High,
            "agent-harness must keep Gemini4Carbon terminal (None) and expose skip_unconfigured_macbook_tier",
        );
    }
}

fn emit_w93(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
