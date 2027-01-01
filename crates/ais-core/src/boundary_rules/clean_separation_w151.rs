use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w151_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
            || ctx.norm.contains("w151/autocode.rs"))
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_tool_loop") {
            if !span.contains("has_real_diff") || !span.contains("name == \"edit_file\" && !is_err")
            {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-EDIT-SUCCESS-AND-REAL-DIFF-NUDGE-W151-001",
                    Severity::Critical,
                    "run_tool_loop must gate ever_mutated on !is_err and check real worktree diff before completion exit",
                );
                break;
            }
        }
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
            || ctx.norm.contains("w151/host_ops.rs"))
            && prod.contains("fn run_power_tune")
            && (!prod.contains("shmem_enabled") || !prod.contains("within_size"))
        {
            emit(
                ctx,
                findings,
                "SRV-THP-SHMEM-WITHIN-SIZE-TLB-W151-002",
                Severity::High,
                "host_ops.rs::run_power_tune must enable transparent_hugepage/shmem_enabled=within_size",
            );
        }
        if (ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
            || ctx.norm.contains("w151/disk_healer.rs"))
            && prod.contains("fn prune_stale_autocode_deps_if_idle")
            && !prod.contains("fs::read_dir(base_p)")
        {
            emit(
                ctx,
                findings,
                "SRV-PER-SURFACE-AUTOCODE-DEPS-HEALER-W151-003",
                Severity::High,
                "disk_healer.rs must iterate per-surface autocode/<surface>/debug/deps subdirectories",
            );
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
