use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w134_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
            && prod.contains("fn handle_model_acquire")
            && !prod.contains("should_evict_primary_for_profile")
        {
            emit(
                ctx,
                findings,
                "SRV-GOVERNOR-CORESIDENT-VRAM-BUDGET-W134-001",
                Severity::High,
                "gpu_governor.rs::handle_model_acquire must gate :8090 eviction via should_evict_primary_for_profile()",
            );
        }
        if ctx
            .norm
            .ends_with("crates/shigaki-srv/src/ops/verify_cli.rs")
            && prod.contains("fn read_pcie_aer_correctable_count")
            && !prod.contains("0000:02:00.0")
        {
            emit(
                ctx,
                findings,
                "SRV-PCIE-DUAL-GPU-NVME-AER-GATE-W134-002",
                Severity::High,
                "verify_cli.rs must monitor PCIe AER errors on both GPU (0000:01:00.0) and NVMe (0000:02:00.0)",
            );
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if ctx.norm.ends_with("crates/agent-loop/src/bench.rs")
            && prod.contains("models/unload")
            && !prod.contains("still_loaded")
        {
            emit(
                ctx,
                findings,
                "AIS-TOURNAMENT-BARRIER-AND-RATCHET-W134-004",
                Severity::High,
                "bench.rs must poll /models until previous model is fully unloaded before loading the next preset",
            );
        }
        if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
            && prod.contains("let use_fast_2b =")
            && !extract_all_rust_fn_spans(prod, None, "run_autocode_attempt")
                .iter()
                .all(|s| !s.contains("use_fast_2b = local_model_stage == 0"))
        {
            emit(
                ctx,
                findings,
                "AGENT-DELEGATION-NO-2B-BURST-THRASH-W134-007",
                Severity::High,
                "autocode.rs must keep Stage-0 simple tasks on warm :8090 primary instead of cold-swapping :8094 to 2B/4B",
            );
        }
    }
    if ctx.pallets.contains(&PalletKind::Core)
        && (ctx
            .norm
            .ends_with("crates/libsql-local/src/operations/financial.rs")
            || ctx
                .norm
                .ends_with("crates/libsql-local/src/operations/workflow.rs")
            || ctx.norm.ends_with("crates/libsql-cloud/src/lib.rs"))
        && (prod.contains("INSERT OR REPLACE INTO accounts")
            || prod.contains("INSERT OR REPLACE INTO scores")
            || prod.contains("INSERT OR REPLACE INTO workflows"))
    {
        emit(
            ctx,
            findings,
            "PROTO-MULTI-TENANT-UPSERT-W134-006",
            Severity::Critical,
            "Multi-tenant tables (accounts/scores/workflows) must use ON CONFLICT DO UPDATE ... WHERE user_id = excluded.user_id",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
