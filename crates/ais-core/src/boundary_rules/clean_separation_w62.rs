use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w62_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w62_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/k8s/04-satellites.yaml")
        || ctx.norm.ends_with("/w62/04-satellites.yaml")
        || ctx.norm.ends_with("infra/k8s/03-entity-databases.yaml")
        || ctx.norm.ends_with("/w62/03-entity-databases.yaml")
    {
        check_w62_configs(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w62_srv_rust(ctx, prod, findings);
}

fn emit_w62(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w62_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w62/inference.rs"))
        && (prod.contains("Dual-Kepler") || prod.contains("GK104"))
    {
        emit_w62(
            ctx,
            findings,
            "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001",
            Severity::High,
            "CANONICAL_KV_SYSTEM_PREAMBLE in inference.rs must identify RTX 3060 Ampere 12GB",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-service/src/sweeps_ext.rs")
        || ctx.norm.ends_with("/w62/sweeps_ext.rs"))
        && prod.contains("Dual-Kepler")
    {
        emit_w62(
            ctx,
            findings,
            "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001",
            Severity::Medium,
            "sweeps_ext.rs GPU compute ledger report must not retain retired Dual-Kepler label",
        );
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w62/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if s.contains("StallDetector::new") && s.contains(", 4)") {
                emit_w62(
                    ctx,
                    findings,
                    "AGT-AUTOCODE-8TURN-WATERFALL-AND-COLD-TASKS-ONLY-WAKE-001",
                    Severity::High,
                    "autocode.rs::run_autocode_cycle must pass max_turns >= 8 to StallDetector::new",
                );
                break;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w62/scheduler.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "should_wake_crm_for_entity") {
            if !s.contains("\"tasks\"") {
                emit_w62(
                    ctx,
                    findings,
                    "AGT-AUTOCODE-8TURN-WATERFALL-AND-COLD-TASKS-ONLY-WAKE-001",
                    Severity::High,
                    "scheduler.rs::should_wake_crm_for_entity must gate early wakes on crm_object == \"tasks\"",
                );
                break;
            }
        }
    }
}

fn check_w62_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("04-satellites.yaml") && ctx.raw.contains("cpu: \"3.0\"") {
        emit_w62(
            ctx,
            findings,
            "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001",
            Severity::Medium,
            "04-satellites.yaml freshcredit-cal and freshcredit-sign must raise limits.cpu above 3.0",
        );
        return;
    }
    if ctx.norm.ends_with("03-entity-databases.yaml")
        && !ctx.raw.contains("autovacuum_vacuum_scale_factor=0.05")
    {
        emit_w62(
            ctx,
            findings,
            "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001",
            Severity::Medium,
            "03-entity-databases.yaml must configure autovacuum_vacuum_scale_factor=0.05",
        );
    }
}

fn check_w62_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || ctx.norm.ends_with("/w62/ai_gsd.rs"))
        && (prod.contains("Dual-Kepler") || prod.contains("GK104"))
    {
        emit_w62(
            ctx,
            findings,
            "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001",
            Severity::High,
            "ai_gsd.rs system prompt must match steward.rs (RTX 3060 Ampere 12GB)",
        );
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/workloads.rs")
        || ctx.norm.ends_with("/w62/workloads.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "count_ns_pods_phase") {
            if !s.contains("pending == 0") {
                emit_w62(
                    ctx,
                    findings,
                    "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001",
                    Severity::High,
                    "verify/workloads.rs::count_ns_pods_phase must tolerate transient Sablier Pending pods",
                );
                break;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w62/disk_healer.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_disk_healer_tick") {
            if !s.contains("prune_stale_autocode_deps_if_idle") {
                emit_w62(
                    ctx,
                    findings,
                    "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001",
                    Severity::High,
                    "disk_healer.rs::run_disk_healer_tick must call prune_stale_autocode_deps_if_idle",
                );
                break;
            }
        }
    }
}
