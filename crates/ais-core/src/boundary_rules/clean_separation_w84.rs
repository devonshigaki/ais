use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w84_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w84_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w84_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w84_agents_and_core(ctx, prod, findings);
    }
}

fn check_w84_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/systemd/sovereign-systemone.service")
        || ctx.norm.ends_with("/w84/sovereign-systemone.service"))
        && ctx.raw.contains("llama-server-cuda")
        && (!ctx.raw.contains("MemoryHigh=2048M")
            || !ctx.raw.contains("MemoryMax=2048M")
            || (!ctx.raw.contains("--cache-ram 256") && !ctx.raw.contains("--cache-ram 512")))
    {
        emit_w84(
            ctx,
            findings,
            "SRV-SYSTEMONE-2G-HEADROOM-AND-MEMO-001",
            Severity::High,
            "sovereign-systemone.service must enforce MemoryHigh=2048M / MemoryMax=2048M and --cache-ram 256|512 to prevent DeltaNet prompt-cache thrash",
        );
    }
}
fn check_w84_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w84/hardware.rs"))
        && prod.contains("fn has_cpu_nvme_bifurcation_witness")
    {
        for span in extract_all_rust_fn_spans(prod, None, "has_cpu_nvme_bifurcation_witness") {
            if !span.contains("is_cpu_peg_nvme_sysfs_path") {
                emit_w84(
                    ctx,
                    findings,
                    "SRV-NVME-CPU-PEG-ROOT-WITNESS-AND-CUTOVER-001",
                    Severity::High,
                    "verify/hardware.rs::has_cpu_nvme_bifurcation_witness must verify CPU PEG root port 0000:00:01.* via is_cpu_peg_nvme_sysfs_path",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/nvme_ssd.rs")
        || ctx.norm.ends_with("/w84/nvme_ssd.rs"))
        && prod.contains("fn run_nvme_provision")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_nvme_provision") {
            if !span.contains("sovereign-systemone.service") || !span.contains("containerd.service")
            {
                emit_w84(
                    ctx,
                    findings,
                    "SRV-NVME-CPU-PEG-ROOT-WITNESS-AND-CUTOVER-001",
                    Severity::High,
                    "ops/nvme_ssd.rs::run_nvme_provision must stop/start containerd.service and sovereign-systemone.service across Option-C cutover",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w84/daemon.rs"))
        && prod.contains("fn unload_idle_burst_router_models")
    {
        for span in extract_all_rust_fn_spans(prod, None, "unload_idle_burst_router_models") {
            if !span.contains("reclaim_slice_inactive_file_cache") {
                emit_w84(
                    ctx,
                    findings,
                    "SRV-IDLE-BURST-CGROUP-FILE-RECLAIM-001",
                    Severity::High,
                    "daemon.rs::unload_idle_burst_router_models must proactively trim burstllm.slice inactive file cache via reclaim_slice_inactive_file_cache",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/dr/verify.rs")
        || ctx.norm.ends_with("/w84/dr_verify.rs"))
        && prod.contains("crm_active")
        && !prod.contains("crm_active < 1800")
    {
        emit_w84(
            ctx,
            findings,
            "DR-VERIFY-WORKLOADS-PARITY-BIJECTION-001",
            Severity::High,
            "dr/verify.rs must align crm_active >= 1800 post-purge parity with verify/workloads.rs",
        );
    }
}

fn check_w84_agents_and_core(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w84/inference.rs"))
        && prod.contains("fn triage_inbound_communication")
        && prod.contains("evaluate_systemone_triage")
    {
        for span in extract_all_rust_fn_spans(prod, None, "triage_inbound_communication") {
            if !span.contains("get_cached_systemone_verdict")
                || !span.contains("set_cached_systemone_verdict")
            {
                emit_w84(
                    ctx,
                    findings,
                    "SRV-SYSTEMONE-2G-HEADROOM-AND-MEMO-001",
                    Severity::High,
                    "inference.rs::triage_inbound_communication must memoize verified SystemOne verdicts across all callers",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/ais-core/src/hw_twin.rs")
        || ctx.norm.ends_with("/w84/hw_twin.rs"))
        && prod.contains("fn verify_empirical_calibration")
        && !prod.contains("rel_error_pct <= 15.0")
    {
        emit_w84(
            ctx,
            findings,
            "AIS-HW-TWIN-CALIBRATED-PARETO-001",
            Severity::High,
            "hw_twin.rs::verify_empirical_calibration must enforce <= 15.0% residual calibration gate",
        );
    }
}

fn emit_w84(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
