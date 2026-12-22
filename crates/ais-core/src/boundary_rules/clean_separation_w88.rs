use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w88_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w88_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w88_agents_rust(ctx, prod, findings);
    }
}

fn check_w88_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w88/host_ops.rs"))
        && prod.contains("fn clamp_turbo_ratio_msr")
    {
        for span in extract_all_rust_fn_spans(prod, None, "clamp_turbo_ratio_msr") {
            if !span.contains("select_vf_cooler_safe_turbo_ratio") {
                emit_w88(
                    ctx,
                    findings,
                    "SRV-VF-COOLER-42X-ADMISSION-AND-MCE-GUARD-001",
                    Severity::High,
                    "host_ops.rs::clamp_turbo_ratio_msr must gate turbo ratio via select_vf_cooler_safe_turbo_ratio (allowing 42x @ 4.20 GHz only with healthy cooler + Vcore >= 1205 mV + BCLK <= 100.5)",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w88/daemon.rs"))
        && prod.contains("fn run_server_sync")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_server_sync") {
            if !span.contains("enforce_live_vf_thermal_ratchet") {
                emit_w88(
                    ctx,
                    findings,
                    "SRV-VF-COOLER-42X-ADMISSION-AND-MCE-GUARD-001",
                    Severity::High,
                    "daemon.rs::run_server_sync must run enforce_live_vf_thermal_ratchet to step down 0x1AD on any live MCE or cooler spike",
                );
                return;
            }
        }
    }
}

fn check_w88_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w88/bench.rs"))
        && prod.contains("fn cmd_bench_counterfactual")
    {
        for span in extract_all_rust_fn_spans(prod, None, "cmd_bench_counterfactual") {
            if !span.contains("verify_paid_tier_canary") {
                emit_w88(
                    ctx,
                    findings,
                    "AGENT-BENCH-GEMINI-PAID-CANARY-AND-SANITIZE-001",
                    Severity::High,
                    "bench.rs::cmd_bench_counterfactual must verify paid-tier Gemini canary before evaluating external Gemini models",
                );
                return;
            }
        }
    }
}

fn emit_w88(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
