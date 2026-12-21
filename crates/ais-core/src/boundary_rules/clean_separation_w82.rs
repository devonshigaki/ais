use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w82_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w82_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w82_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w82_agents(ctx, prod, findings);
    }
}

fn check_w82_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/systemd/sovereign-sd.service")
        || ctx.norm.ends_with("/w82/sovereign-sd.service"))
        && (!ctx.raw.contains("MemoryHigh=16G") || !ctx.raw.contains("MemoryMax=16G"))
    {
        emit_w82(
            ctx,
            findings,
            "SRV-SD-16G-HEADROOM-AND-LLAMA-CACHE-1024-001",
            Severity::High,
            "sovereign-sd.service must allocate MemoryHigh=16G / MemoryMax=16G inside 20G burstllm.slice to avoid Flux mmap direct-reclaim stalls",
        );
        return;
    }
    if (ctx.norm.ends_with("infra/systemd/sovereign-llama.service")
        || ctx.norm.ends_with("/w82/sovereign-llama.service"))
        && ctx.raw.contains("llama-launch")
        && (!ctx.raw.contains("--cache-ram 1024") || !ctx.raw.contains("--load-mode none"))
    {
        emit_w82(
            ctx,
            findings,
            "SRV-SD-16G-HEADROOM-AND-LLAMA-CACHE-1024-001",
            Severity::High,
            "sovereign-llama.service must bound --cache-ram 1024 and pass --load-mode none within MemoryMax=7168M",
        );
    }
}

fn check_w82_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w82/beta_deploy.rs"))
        && prod.contains("fn sync_live_systemd_and_traefik")
        && !prod.contains("99-shigaki-nvme.conf")
    {
        emit_w82(
            ctx,
            findings,
            "SRV-HOST-CONFIG-SYNC-VERIFY-BIJECTION-001",
            Severity::High,
            "beta_deploy.rs::sync_live_systemd_and_traefik must sync 99-shigaki-nvme.conf to /etc/modprobe.d/99-shigaki-nvme.conf",
        );
    }
}

fn check_w82_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w82/scheduler.rs"))
        && prod.contains("fn should_wake_crm_for_entity")
    {
        if !prod.contains("should_wake_cold_satellite_for_background") {
            emit_w82(
                ctx,
                findings,
                "AGENT-COLD-SABLIER-NO-BACKGROUND-WAKE-001",
                Severity::High,
                "scheduler.rs must gate cold Sablier entity background sweeps via should_wake_cold_satellite_for_background",
            );
            return;
        }
        for span in extract_all_rust_fn_spans(prod, None, "should_wake_crm_for_entity") {
            if !span.contains("FreshcreditCom") {
                emit_w82(
                    ctx,
                    findings,
                    "AGENT-COLD-SABLIER-NO-BACKGROUND-WAKE-001",
                    Severity::High,
                    "scheduler.rs::should_wake_crm_for_entity must scope schema_stale wakes strictly to EntitySlug::FreshcreditCom",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w82/autocode.rs"))
        && prod.contains("BacklogQuarantine")
        && prod.contains(
            "DELETE FROM backlog_quarantine WHERE last_error = 'inflight_pre_compile_strike';",
        )
    {
        emit_w82(
            ctx,
            findings,
            "AGENT-AUTOCODE-INFLIGHT-STRIKE-PROMOTE-NOT-DELETE-001",
            Severity::High,
            "autocode.rs::BacklogQuarantine::open must promote repeated (failures >= 2) inflight strikes rather than unconditionally deleting them",
        );
    }
}

fn emit_w82(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
