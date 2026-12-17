use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w59_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-llama-burst.service")
        || ctx.norm.ends_with("/w59/sovereign-llama-burst.service")
        || ctx.norm.ends_with("infra/hardware/stock_specs.json")
        || ctx.norm.ends_with("/w59/stock_specs.json")
        || ctx.norm.ends_with("audit/raw/autoresearch_baselines.json")
        || ctx.norm.ends_with("/w59/autoresearch_baselines.json")
    {
        check_w59_configs(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w59_srv_rust(ctx, prod, findings);
}

fn emit_w59(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w59_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("sovereign-llama-burst.service") {
        if !ctx.raw.contains("OOMScoreAdjust=800") {
            emit_w59(
                ctx,
                findings,
                "SRV-BETA-DEPLOY-TUNING-AND-EARLYOOM-SSOT-001",
                Severity::High,
                "sovereign-llama-burst.service must set OOMScoreAdjust=800 so earlyoom sheds :8094 burst before :8090 primary",
            );
        }
        return;
    }
    if ctx.norm.ends_with("stock_specs.json") {
        if ctx.raw.contains("\"configured_power_cap_watts\": 150.0") {
            emit_w59(
                ctx,
                findings,
                "SRV-STOCK-SPECS-170W-AND-CUDA-BASELINES-001",
                Severity::High,
                "stock_specs.json must update configured_power_cap_watts from 150.0 to 170.0",
            );
        }
        return;
    }
    if ctx.norm.ends_with("autoresearch_baselines.json")
        && ctx.raw.contains("\"vulkan\"")
        && !ctx.raw.contains("Ampere_CUDA_sm86")
    {
        emit_w59(
            ctx,
            findings,
            "SRV-STOCK-SPECS-170W-AND-CUDA-BASELINES-001",
            Severity::Medium,
            "autoresearch_baselines.json must reflect ratified Ampere_CUDA_sm86 baselines rather than retired Kepler baselines",
        );
    }
}

fn check_w59_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        || ctx.norm.ends_with("/w59/gpu_governor.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "evaluate_gpu_thermal_state") {
            if s.contains("max_temp_c >= 48.0") || s.contains("max_delta_5m_c >= 8.0") {
                emit_w59(
                    ctx,
                    findings,
                    "SRV-AMPERE-GOVERNOR-NO-KEPLER-COLD-DRAIN-001",
                    Severity::High,
                    "evaluate_gpu_thermal_state Ampere path must use >=65C / >=15C delta guard rather than Kepler 48C/8C cold-idle false drain",
                );
                break;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w59/beta_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_and_traefik") {
            if !s.contains("sync_tuning_and_burst_alias") {
                emit_w59(
                    ctx,
                    findings,
                    "SRV-BETA-DEPLOY-TUNING-AND-EARLYOOM-SSOT-001",
                    Severity::High,
                    "beta_deploy.rs::sync_live_systemd_and_traefik must invoke sync_tuning_and_burst_alias for models.ini & llama_vulkan.env SSOT",
                );
                break;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        || ctx.norm.ends_with("/w59/security.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !s.contains("models.ini") || !s.contains("llama_vulkan.env") {
                emit_w59(
                    ctx,
                    findings,
                    "SRV-BETA-DEPLOY-TUNING-AND-EARLYOOM-SSOT-001",
                    Severity::High,
                    "verify/security.rs::check_live_repo_parity must verify models.ini & llama_vulkan.env parity via resolve_host_etc_path",
                );
                break;
            }
        }
    }
}
