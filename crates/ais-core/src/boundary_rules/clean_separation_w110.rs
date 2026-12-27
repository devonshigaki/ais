use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w110_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w110_srv(ctx, findings);
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for span in extract_all_rust_fn_spans(prod, Some("OutboxStore"), "record_tool_health") {
                if !span.contains("WHERE tool_health_status.last_status != 'OK'")
                    || !span.contains("3600")
                {
                    emit(
                        ctx,
                        findings,
                        "AGENT-TOOL-HEALTH-NOOP-WRITE-GUARD-001",
                        Severity::High,
                        "record_tool_health must guard OK->OK updates with WHERE state-change/3600s filter",
                    );
                    break;
                }
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w110_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_w110_srv_rust(ctx, prod, findings);
    }
    if ctx.norm.ends_with("infra/systemd/k3s-kubelet-reserve.yaml")
        && !ctx.raw.contains("cgroup-driver=systemd")
    {
        emit(
            ctx,
            findings,
            "K3S-SYSTEMD-CGROUP-AND-ENTITY-PG-CHECKPOINT-001",
            Severity::High,
            "k3s-kubelet-reserve.yaml must pin cgroup-driver=systemd",
        );
    }
    if ctx.norm.ends_with("infra/k8s/03-entity-databases.yaml")
        && ctx.raw.contains("name: entity-postgres")
        && ctx.raw.matches("checkpoint_timeout=15min").count() < 4
    {
        emit(
            ctx,
            findings,
            "K3S-SYSTEMD-CGROUP-AND-ENTITY-PG-CHECKPOINT-001",
            Severity::Medium,
            "03-entity-databases.yaml must set checkpoint_timeout=15min on all 4 entity-postgres deployments",
        );
    }
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("class SovereignEpochCoordinator")
        && ctx.raw.contains("function canServeCachedCoord(")
        && !ctx.raw.contains("canStaleWhileRevalidateBareMetal")
    {
        emit(
            ctx,
            findings,
            "EDGE-COORD-CACHE-LOW-CCN-001",
            Severity::Medium,
            "canServeCachedCoord must delegate bare-metal SWR check via canStaleWhileRevalidateBareMetal",
        );
    }
}

fn check_w110_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "program_vf_turbo_ratio_msr") {
            if !span.contains("select_vf_cooler_program_turbo_ratio")
                || span.contains("read_proc_interrupts_mce_and_thr().unwrap_or(0) > 0")
            {
                emit(
                    ctx,
                    findings,
                    "HW-VF-SCHMITT-DEADBAND-001",
                    Severity::High,
                    "program_vf_turbo_ratio_msr must use select_vf_cooler_program_turbo_ratio without boot MCE latch",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "vcore_with_verify_vdroop_hysteresis") {
            if !span.contains("saturating_add(24)") || !span.contains("mv >= 1192") {
                emit(
                    ctx,
                    findings,
                    "HW-VF-SCHMITT-DEADBAND-001",
                    Severity::High,
                    "vcore_with_verify_vdroop_hysteresis must provide +24 mV margin for <=40x at >=1192 mV",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/timers/wal_stream.rs")
        && prod.contains("fn ship_sqlite_stores(")
        && !prod.contains("AGENT_SQLITE_DELTA_COOLDOWN_SECS")
    {
        emit(
            ctx,
            findings,
            "WAL-AGENT-TIERED-COOLDOWN-AND-RPO-6H-LIVENESS-001",
            Severity::High,
            "wal_stream.rs must throttle AGENT_STATE_DIR delta uploads via AGENT_SQLITE_DELTA_COOLDOWN_SECS",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/rpo.rs")
        && prod.contains("fn sync_rpo_sqld(")
        && (!prod.contains("sync_single_sqld_cluster_rpo")
            || !prod.contains("dump_sqld_ns_with_404_fallback_filtered"))
    {
        emit(
            ctx,
            findings,
            "WAL-AGENT-TIERED-COOLDOWN-AND-RPO-6H-LIVENESS-001",
            Severity::High,
            "dr/rpo.rs::sync_rpo_sqld must unify sqld clusters with 6h-bounded non-lease dedup",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/vault_http.rs")
        && prod.contains("fn verify_pod_proc_attestation")
        && !prod.contains("kubepods/")
    {
        emit(
            ctx,
            findings,
            "K3S-SYSTEMD-CGROUP-AND-ENTITY-PG-CHECKPOINT-001",
            Severity::High,
            "vault_http.rs::verify_pod_proc_attestation must accept kubepods.slice/ and kubepods/",
        );
    }
}
