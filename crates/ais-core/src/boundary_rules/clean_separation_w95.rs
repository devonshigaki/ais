use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w95_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w95_srv_units(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w95_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w95_agents_rust(ctx, prod, findings);
        }
    }
}

fn check_w95_srv_units(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/systemd/sovereign-sd.service")
        || ctx.norm.ends_with("infra/systemd/sovereign-video.service")
        || ctx.norm.ends_with("/w95/sovereign-sd.service"))
        && ctx.raw.contains("--weight-residency-ttl 0")
    {
        emit_w95(
            ctx,
            findings,
            "SRV-VRAM-RESIDENCY-TTL-BOUNDED-001",
            Severity::High,
            "sd-server units must use bounded --weight-residency-ttl (e.g. 90s), never 0 (prevents 12 GB RTX 3060 VRAM deadlock)",
        );
    }
    if (ctx
        .norm
        .ends_with("infra/systemd/sovereign-host-ssh-tunnel.service")
        || ctx.norm.ends_with("/w95/sovereign-host-ssh-tunnel.service"))
        && (!ctx.raw.contains("Conflicts=k3s.service")
            || !ctx
                .raw
                .contains("ConditionPathIsMountPoint=!/run/sovereign-vault"))
    {
        emit_w95(
            ctx,
            findings,
            "SRV-HOST-RESCUE-SSH-NO-REPLICA-COLLISION-001",
            Severity::Critical,
            "sovereign-host-ssh-tunnel.service must declare Conflicts=k3s.service and ConditionPathIsMountPoint=!/run/sovereign-vault",
        );
    }
}

fn check_w95_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w95/cgroups.rs"))
        && prod.contains("fn should_reclaim_burst_slice")
    {
        for span in extract_all_rust_fn_spans(prod, None, "should_reclaim_burst_slice") {
            if span.contains("sd_cur_bytes < 512") {
                emit_w95(
                    ctx,
                    findings,
                    "SRV-CGROUP-BURSTLLM-ANON-RECLAIM-001",
                    Severity::High,
                    "cgroups.rs::should_reclaim_burst_slice must gate on anonymous RSS, not memory.current (clean Flux mmap pages)",
                );
                return;
            }
        }
    }
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/verify_cli.rs")
        || ctx.norm.ends_with("/w95/verify_cli.rs"))
        && prod.contains("fn run_stress_test")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_stress_test") {
            if !span.contains("99-flipper-lockdown.conf") {
                emit_w95(
                    ctx,
                    findings,
                    "SRV-AWAY-LOCKDOWN-STRESS-PARITY-001",
                    Severity::Medium,
                    "verify_cli.rs::run_stress_test must accept active away-mode 99-flipper-lockdown.conf alongside docked Flipper",
                );
                return;
            }
        }
    }
}

fn check_w95_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.ends_with("/w95/converge.rs"))
        && prod.contains("fn cmd_converge")
    {
        for span in extract_all_rust_fn_spans(prod, None, "cmd_converge") {
            if !span.contains("merge-tree") {
                emit_w95(
                    ctx,
                    findings,
                    "AGENT-CONVERGE-MERGE-TREE-001",
                    Severity::High,
                    "converge.rs::cmd_converge must verify conflict/subsumption via git merge-tree --write-tree",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w95/bench.rs"))
        && prod.contains("fn run_swe_single_arm")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_swe_single_arm") {
            if !span.contains("resolve_exec_scratch_dir") {
                emit_w95(
                    ctx,
                    findings,
                    "AGENT-BENCH-NOEXEC-SCRATCH-SAFE-001",
                    Severity::Medium,
                    "bench.rs::run_swe_single_arm must resolve an exec-capable scratch dir via resolve_exec_scratch_dir",
                );
                return;
            }
        }
    }
}

fn emit_w95(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
