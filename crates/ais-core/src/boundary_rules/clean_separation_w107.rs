use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w107_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if ctx
            .norm
            .ends_with("infra/systemd/sovereign-gpu-governor.service")
            && ctx.raw.contains("User=shigaki89")
            && ctx.raw.contains("RuntimeDirectory=shigaki-srv")
        {
            emit(
                ctx,
                findings,
                "SYSTEMD-RUNTIMEDIR-NO-CROSS-UID-SHARE-001",
                Severity::High,
                "sovereign-gpu-governor.service must use disjoint RuntimeDirectory=shigaki-governor",
            );
        }
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w107_srv_rust(ctx, prod, findings);
        }
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for span in extract_all_rust_fn_spans(prod, None, "prune_old_operational_logs") {
                if !span.contains("apollo:person_credits:%") || !span.contains("ai_trace_spans") {
                    emit(
                        ctx,
                        findings,
                        "AGENT-SQLITE-WATERMARK-AND-TRACE-RETENTION-001",
                        Severity::Medium,
                        "prune_old_operational_logs must prune apollo:person_credits:% and ai_trace_spans",
                    );
                    break;
                }
            }
        }
    }
}

fn check_w107_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/helpers.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "install_reconciled_sqld_namespaces") {
            if span.contains("reset_sqld_metastore_for_fs_recovery")
                && !span.contains("reset_sqld_metastore_wal_only")
            {
                emit(
                    ctx,
                    findings,
                    "DR-SQLD-METASTORE-PRESERVE-AND-ORPHAN-ISOLATION-001",
                    Severity::Critical,
                    "install_reconciled_sqld_namespaces must call reset_sqld_metastore_wal_only",
                );
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "dump_all_sqld_namespaces") {
            if !span.contains("dump_sqld_ns_with_404_fallback") {
                emit(
                    ctx,
                    findings,
                    "DR-SQLD-METASTORE-PRESERVE-AND-ORPHAN-ISOLATION-001",
                    Severity::Critical,
                    "dump_all_sqld_namespaces must isolate HTTP 404 stubs via dump_sqld_ns_with_404_fallback",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/rpo.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_rpo_sync") {
            if span.contains("sync_rpo_sqld(")
                && (!span.contains("sync_err") || !span.contains("sync_spare_hourly_rpo"))
            {
                emit(
                    ctx,
                    findings,
                    "DR-RPO-LOCAL-MIRROR-PARITY-ON-PARTIAL-ERR-001",
                    Severity::High,
                    "run_rpo_sync must flush local mirrors even on partial RPO errors",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "is_h80i_cooler_healthy_live") {
            if span.contains("collect_hw_telemetry_snapshot") {
                emit(
                    ctx,
                    findings,
                    "SRV-VF-THERMAL-ZERO-SUBPROC-AND-HYSTERESIS-001",
                    Severity::High,
                    "is_h80i_cooler_healthy_live must avoid collect_hw_telemetry_snapshot subprocess storm",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "enforce_live_vf_thermal_ratchet") {
            if !span.contains("VfThermalRatchetState") || !span.contains("RecoverSafeMax") {
                emit(
                    ctx,
                    findings,
                    "SRV-VF-THERMAL-ZERO-SUBPROC-AND-HYSTERESIS-001",
                    Severity::High,
                    "enforce_live_vf_thermal_ratchet must debounce and recover via VfThermalRatchetState",
                );
                break;
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
