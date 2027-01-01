use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w86_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w86_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w86_agents_rust(ctx, prod, findings);
    }
}

fn check_w86_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs") || ctx.norm.ends_with("/w86/psi.rs"))
        && prod.contains("fn run_psi_shedder")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_psi_shedder") {
            if !span.contains("is_severe_host_or_kubepods_mem_pressure") {
                emit_w86(
                    ctx,
                    findings,
                    "SRV-PSI-SUBHIERARCHY-MEM-PRESSURE-001",
                    Severity::High,
                    "psi.rs::run_psi_shedder must branch shedding/recovery on edge_mem_avg10 via is_severe_host_or_kubepods_mem_pressure, never raw host mem_avg10",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w86/daemon.rs"))
        && prod.contains("fn unload_idle_burst_router_models")
    {
        for span in extract_all_rust_fn_spans(prod, None, "unload_idle_burst_router_models") {
            if !span.contains("is_burst_cpu_active") {
                emit_w86(
                    ctx,
                    findings,
                    "SRV-DAEMON-BURST-CPUSTAT-ACTIVITY-001",
                    Severity::High,
                    "daemon.rs::unload_idle_burst_router_models must check cgroup cpu.stat activity via is_burst_cpu_active before unloading :8094 mid-generation",
                );
                return;
            }
        }
    }
}

fn check_w86_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ((ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w86/gemini.rs"))
        && prod.contains("fn resolve_burst_model")
    {
        for span in extract_all_rust_fn_spans(prod, None, "resolve_burst_model") {
            if !span.contains("allows_large_31g_burst_preset_with_nvme") {
                emit_w86(
                    ctx,
                    findings,
                    "AGENT-QWEN4-NVME-FAST-TIER-UNLOCK-001",
                    Severity::High,
                    "gemini.rs::resolve_burst_model must unlock Qwen4 on 32 GiB hosts when /srv/nvme_vault is mounted via allows_large_31g_burst_preset_with_nvme",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w86/bench.rs"))
        && prod.contains("fn evaluate_arm")
    {
        for span in extract_all_rust_fn_spans(prod, None, "evaluate_arm") {
            if !span.contains("seen_patches") || !span.contains("max_turns") {
                emit_w86(
                    ctx,
                    findings,
                    "AGENT-BENCH-FIXPOINT-MULTITURN-RAII-001",
                    Severity::High,
                    "bench.rs::evaluate_arm must run fixpoint-stopped multi-turn evaluation (max_turns + seen_patches) with RAII workspace cleanup",
                );
                return;
            }
        }
    }
}

fn emit_w86(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
