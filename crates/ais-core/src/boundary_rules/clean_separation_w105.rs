use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w105_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w105_text(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w105_rust(ctx, prod, findings);
        }
    }
}

fn check_w105_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("infra/host-configs/99-shigaki-sovereign.conf")
        && (!ctx.raw.contains("kernel.softlockup_panic = 1")
            || !ctx.raw.contains("kernel.hung_task_panic = 1"))
    {
        emit_w105(
            ctx,
            findings,
            "SRV-WATCHDOG-UNBLACKLIST-AND-60S-CONF-001",
            Severity::Critical,
            "99-shigaki-sovereign.conf must enable kernel.softlockup_panic=1 and kernel.hung_task_panic=1",
        );
    }
    if ctx
        .norm
        .ends_with("infra/systemd/99-hardware-watchdog.conf")
        && !ctx.raw.contains("RuntimeWatchdogSec=60s")
    {
        emit_w105(
            ctx,
            findings,
            "SRV-WATCHDOG-UNBLACKLIST-AND-60S-CONF-001",
            Severity::Critical,
            "99-hardware-watchdog.conf must pin RuntimeWatchdogSec=60s",
        );
    }
    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-watchdog-load.service")
        && !ctx.raw.contains("/sbin/modprobe iTCO_wdt")
    {
        emit_w105(
            ctx,
            findings,
            "SRV-WATCHDOG-UNBLACKLIST-AND-60S-CONF-001",
            Severity::Critical,
            "sovereign-watchdog-load.service must call /sbin/modprobe iTCO_wdt (bypassing Ubuntu kmod deny-list)",
        );
    }
    if ctx.norm.ends_with("infra/host-configs/ups.conf") && !ctx.raw.contains("pollonly") {
        emit_w105(
            ctx,
            findings,
            "SRV-FLIPPER-RUN-SSHD-AND-NUT-POLLONLY-001",
            Severity::High,
            "ups.conf must set pollonly for CyberPower USB HID stability",
        );
    }
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("class SovereignEpochCoordinator")
        && (!ctx.raw.contains("EPHEMERAL_PRESENCE_PATHS") || !ctx.raw.contains("purge_ephemeral"))
    {
        emit_w105(
            ctx,
            findings,
            "EDGE-EPHEMERAL-PRESENCE-NO-BUFFER-001",
            Severity::High,
            "failover-worker.js must drop /public/v1/mac-presence without buffering/gcpDirty and expose purge_ephemeral",
        );
    }
}

fn check_w105_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        && prod.contains("fn select_vf_cooler_safe_turbo_ratio")
    {
        for span in extract_all_rust_fn_spans(prod, None, "select_vf_cooler_safe_turbo_ratio") {
            if !span.contains("mv >= 1245") || !span.contains("bclk_capped.min(39)") {
                emit_w105(
                    ctx,
                    findings,
                    "SRV-IVYBRIDGE-VF-SAFE-FLOOR-001",
                    Severity::Critical,
                    "select_vf_cooler_safe_turbo_ratio must gate 42x on >=1245mV and cap <1210mV to <=39x",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/flipper.rs")
        && prod.contains("\"-t\"")
        && !prod.contains("create_dir_all(\"/run/sshd\")")
    {
        emit_w105(
            ctx,
            findings,
            "SRV-FLIPPER-RUN-SSHD-AND-NUT-POLLONLY-001",
            Severity::High,
            "flipper.rs must ensure /run/sshd exists before invoking sshd -t",
        );
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/dr/backup.rs")
        || ctx.norm.ends_with("crates/shigaki-srv/src/dr/rpo.rs"))
        && !prod.contains("/run/shigaki-srv/self_fenced")
    {
        emit_w105(
            ctx,
            findings,
            "SRV-DR-FENCE-GATE-AND-KUBEPODS-CACHE-001",
            Severity::Critical,
            "DR backup/RPO entrypoints must skip cleanly when /run/shigaki-srv/self_fenced exists",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        && prod.contains("fn run_burst_cache_reclaim_loop")
        && !prod.contains("reclaim_dr_slice_if_idle_in")
    {
        emit_w105(
            ctx,
            findings,
            "SRV-DR-FENCE-GATE-AND-KUBEPODS-CACHE-001",
            Severity::High,
            "cgroups.rs must reclaim dead post-DR file cache via reclaim_dr_slice_if_idle_in",
        );
    }
}

fn emit_w105(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
