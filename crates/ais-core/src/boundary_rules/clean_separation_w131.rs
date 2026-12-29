use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w131_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w131_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w131_srv_rust(ctx, prod, findings);
        }
    }
}

fn check_w131_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") && ctx.raw.contains("[qwen4-35b-a3b]") {
        let sec = ctx
            .raw
            .split_once("[qwen4-35b-a3b]")
            .map(|(_, rest)| rest.split("\n[").next().unwrap_or(rest))
            .unwrap_or("");
        let has_mmap = sec.contains("load-mode = mmap");
        let has_cache = sec.contains("moe-cache-mib =") && sec.contains("moe-cache-cpu-share =");
        let pinned_oom = sec.contains("load-mode = none");
        if pinned_oom || !has_mmap || !has_cache {
            emit(
                ctx,
                findings,
                "SRV-MOE-MMAP-AND-GPU-CACHE-W131-001",
                Severity::High,
                "models.ini [qwen4-35b-a3b] must use load-mode = mmap with explicit moe-cache-mib and moe-cache-cpu-share (prevents swapless OOM and 12 tok/s CPU MoE stall)",
            );
        }
    }
    if ctx.norm.ends_with("infra/tuning/models_primary.ini")
        && ctx.raw.contains("[qwen35-9b]")
        && !ctx.raw.contains("load-on-startup = true")
    {
        emit(
            ctx,
            findings,
            "SRV-PRIMARY-MODELS-INI-SSOT-W131-003",
            Severity::Medium,
            "models_primary.ini must keep [qwen35-9b] tracked as SSOT with load-on-startup = true",
        );
    }
}

fn check_w131_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        && prod.contains("fn rent_host_slot_sync_with_priority")
    {
        let bad_spawn = extract_all_rust_fn_spans(prod, None, "rent_host_slot_sync_with_priority")
            .iter()
            .any(|s| {
                s.contains("tokio::runtime::Builder") || s.contains("reqwest::Client::builder")
            });
        if bad_spawn {
            emit(
                ctx,
                findings,
                "SRV-GOVERNOR-POOLED-SYNC-CLIENT-W131-002",
                Severity::High,
                "gpu_governor.rs::rent_host_slot_sync_with_priority must reuse shared_sync_governor_handle() instead of spawning runtime/client per call (:8097 TIME-WAIT churn)",
            );
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
