use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w85_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w85_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w85_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w85_agents(ctx, prod, findings);
    }
}

fn check_w85_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w85/models.ini") {
        if ctx.raw.contains("spec-type = ngram-mod") {
            emit_w85(
                ctx,
                findings,
                "SRV-DENSE-NGRAM-SIMPLE-AND-MODELS-SSOT-001",
                Severity::High,
                "models.ini must replace legacy ngram-mod with zero-VRAM spec-type = ngram-simple on dense GPU presets",
            );
            return;
        }
        for sec_hdr in [
            "[qwen35-2b]",
            "[qwen35-4b]",
            "[qwen35-9b]",
            "[gemma4-12b-it]",
            "[qwen3-14b]",
            "[qwen25-coder-14b]",
            "[deepseek-r1-qwen3-8b]",
            "[deepseek-prover-v2-7b]",
        ] {
            if let Some((_, rest)) = ctx.raw.split_once(sec_hdr) {
                let sec = rest.split("\n[").next().unwrap_or(rest);
                if !sec.contains("spec-type = ngram-simple") {
                    emit_w85(
                        ctx,
                        findings,
                        "SRV-DENSE-NGRAM-SIMPLE-AND-MODELS-SSOT-001",
                        Severity::High,
                        "models.ini dense GPU presets must configure zero-VRAM spec-type = ngram-simple",
                    );
                    return;
                }
            }
        }
    }
}

fn check_w85_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w85/host_ops.rs"))
        && prod.contains("fn tune_block_and_disk_apm")
    {
        for span in extract_all_rust_fn_spans(prod, None, "tune_block_and_disk_apm") {
            if !span.contains("enforce_nvme_apst_sysfs") {
                emit_w85(
                    ctx,
                    findings,
                    "SRV-NVME-APST-SYSFS-ENFORCE-AND-VERIFY-001",
                    Severity::High,
                    "host_ops.rs::tune_block_and_disk_apm must clamp nvme_core default_ps_max_latency_us <= 5500 via enforce_nvme_apst_sysfs",
                );
                return;
            }
        }
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w85/hardware.rs"))
        && prod.contains("fn check_dm_queue_alignment")
        && !prod.contains("evaluate_nvme_apst_latency_us")
    {
        emit_w85(
            ctx,
            findings,
            "SRV-NVME-APST-SYSFS-ENFORCE-AND-VERIFY-001",
            Severity::High,
            "verify/hardware.rs::check_dm_queue_alignment must fail closed on nvme_core default_ps_max_latency_us > 5500 via evaluate_nvme_apst_latency_us",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w85/cgroups.rs"))
        && prod.contains("fn run_burst_cache_reclaim_loop")
        && !prod.contains("should_reclaim_burst_slice")
    {
        emit_w85(
            ctx,
            findings,
            "SRV-CGROUP-RECLAIM-WRITABLE-CONTROLPLANE-001",
            Severity::High,
            "cgroups.rs must gate burstllm.slice proactive memory.reclaim via should_reclaim_burst_slice",
        );
    }
}

fn check_w85_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w85/bench.rs"))
        && prod.contains("fn cmd_bench_counterfactual")
        && !prod.contains("resolve_bench_model_and_endpoint")
    {
        emit_w85(
            ctx,
            findings,
            "AGENT-BENCH-MULTIMODEL-IDENTICAL-SUITE-001",
            Severity::High,
            "bench.rs::cmd_bench_counterfactual must support multi-model --models evaluation over identical N12_STRATIFIED_TASKS via resolve_bench_model_and_endpoint",
        );
    }
}

fn emit_w85(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
