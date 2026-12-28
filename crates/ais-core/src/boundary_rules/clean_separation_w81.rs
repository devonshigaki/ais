use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w81_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w81_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w81_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w81_agents(ctx, prod, findings);
    }
}

fn check_w81_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/host-configs/99-shigaki-nvme.conf")
        || ctx.norm.ends_with("/w81/99-shigaki-nvme.conf"))
        && !ctx.raw.contains("default_ps_max_latency_us=5500")
    {
        emit_w81(
            ctx,
            findings,
            "SRV-NVME-PCIE-X8-WITNESS-AND-APST-001",
            Severity::High,
            "99-shigaki-nvme.conf must bound nvme_core default_ps_max_latency_us=5500 on LTR-less Z77 root ports",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("infra/systemd/sovereign-systemone.service")
        || ctx.norm.ends_with("/w81/sovereign-systemone.service"))
        && ctx.raw.contains("llama-server-cuda")
        && (!ctx.raw.contains("--load-mode none")
            || !ctx.raw.contains("--kv-unified")
            || (!ctx.raw.contains("--cache-ram 128")
                && !ctx.raw.contains("--cache-ram 256")
                && !ctx.raw.contains("--cache-ram 512")))
    {
        emit_w81(
            ctx,
            findings,
            "SRV-SYSTEMONE-KV-UNIFIED-AND-SD-MMAP-001",
            Severity::High,
            "sovereign-systemone.service must pass --load-mode none --kv-unified --cache-ram 128|256|512 to avoid boot-time stalls",
        );
        return;
    }
    if (ctx.norm.ends_with("infra/systemd/sovereign-sd.service")
        || ctx.norm.ends_with("/w81/sovereign-sd.service"))
        && !ctx.raw.contains("--mmap")
    {
        emit_w81(
            ctx,
            findings,
            "SRV-SYSTEMONE-KV-UNIFIED-AND-SD-MMAP-001",
            Severity::High,
            "sovereign-sd.service must pass --mmap so Flux weights do not spike AnonPages inside burstllm.slice",
        );
    }
}

fn check_w81_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w81/hardware.rs"))
        && prod.contains("fn evaluate_ampere_pcie_x16")
        && (!prod.contains("evaluate_ampere_pcie_x16_with_nvme_witness")
            || !prod.contains("has_cpu_nvme_bifurcation_witness"))
    {
        emit_w81(
            ctx,
            findings,
            "SRV-NVME-PCIE-X8-WITNESS-AND-APST-001",
            Severity::High,
            "verify/hardware.rs must permit PCIe x8 on RTX 3060 iff has_cpu_nvme_bifurcation_witness() is present",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w81/disk_healer.rs"))
        && prod.contains("fn parse_smart_json")
        && !prod.contains("nvme_smart_health_information_log")
    {
        emit_w81(
            ctx,
            findings,
            "SRV-NVME-SMART-AND-CGROUP-IOMAX-001",
            Severity::High,
            "disk_healer.rs parse_smart_json must parse nvme_smart_health_information_log for NVMe drives",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w81/cgroups.rs"))
        && prod.contains("fn enforce_cgroups")
        && !prod.contains("enforce_nvme_burst_io_max")
    {
        emit_w81(
            ctx,
            findings,
            "SRV-NVME-SMART-AND-CGROUP-IOMAX-001",
            Severity::High,
            "cgroups.rs enforce_cgroups must dynamically enforce burstllm.slice NVMe io.max via enforce_nvme_burst_io_max",
        );
    }
}

fn check_w81_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w81/inference.rs"))
        && prod.contains("fn generate_image_b64")
    {
        for span in extract_all_rust_fn_spans(prod, None, "generate_image_b64") {
            if !span.contains("unload_burst_model_at") {
                emit_w81(
                    ctx,
                    findings,
                    "AGENT-SD-PRE-UNLOAD-BURST-LOW-RAM-001",
                    Severity::High,
                    "inference.rs generate_image_b64 must unload :8094 burst model under low MemAvailable before invoking sd-server",
                );
                return;
            }
        }
    }
}

fn emit_w81(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
