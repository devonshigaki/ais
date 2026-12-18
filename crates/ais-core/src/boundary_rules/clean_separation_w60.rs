use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w60_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w60_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/systemd/aiops.slice")
        || ctx.norm.ends_with("/w60/aiops.slice")
        || ctx.norm.ends_with("infra/systemd/sovereign-llama.service")
        || ctx.norm.ends_with("/w60/sovereign-llama.service")
        || ctx.norm.ends_with("infra/k8s/03-databases.yaml")
        || ctx.norm.ends_with("/w60/03-databases.yaml")
        || ctx.norm.ends_with("infra/k8s/04-libsql.yaml")
        || ctx.norm.ends_with("/w60/04-libsql.yaml")
    {
        check_w60_configs(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w60_srv_rust(ctx, prod, findings);
}

fn emit_w60(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w60_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w60/scheduler.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_staggered_entity_agent_sweeps") {
            let has_else_true = s.contains("else {\n        true") || s.contains("else { true }");
            let gates_steward = s.contains("AgentRoleSlug::StewardOps");
            let checks_crm_awake = s.contains("!crm_awake");
            if has_else_true || !checks_crm_awake || !gates_steward {
                emit_w60(
                    ctx,
                    findings,
                    "AGT-SABLIER-COLD-STEWARD-HYSTERESIS-001",
                    Severity::High,
                    "run_staggered_entity_agent_sweeps must return false when cold and gate CrmHygiene|LeadScoring|StewardOps on !crm_awake",
                );
                break;
            }
        }
    }
}

fn check_w60_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("aiops.slice") {
        if !ctx.raw.contains("MemoryMax=12G") || ctx.raw.contains("MemoryMax=10G") {
            emit_w60(
                ctx,
                findings,
                "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001",
                Severity::High,
                "aiops.slice must allocate MemoryMax=12G to prevent memory.events max reclaim stalls",
            );
        }
        return;
    }
    if ctx.norm.ends_with("sovereign-llama.service") {
        if !ctx.raw.contains("MemoryMax=7168M") || ctx.raw.contains("--spec-type ngram-mod") {
            emit_w60(
                ctx,
                findings,
                "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001",
                Severity::High,
                "sovereign-llama.service must set MemoryMax=7168M without stale --spec-type ngram-mod",
            );
        }
        return;
    }
    if ctx.norm.ends_with("03-databases.yaml") {
        if !ctx.raw.contains("autovacuum_vacuum_scale_factor = 0.05") {
            emit_w60(
                ctx,
                findings,
                "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001",
                Severity::Medium,
                "03-databases.yaml must configure autovacuum_vacuum_scale_factor = 0.05",
            );
        }
        return;
    }
    if ctx.norm.ends_with("04-libsql.yaml") && ctx.raw.contains("cpu: \"4.0\"") {
        emit_w60(
            ctx,
            findings,
            "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001",
            Severity::Medium,
            "04-libsql.yaml must raise freshcredit-libsql CPU limit above 4.0 to eliminate CFS throttling",
        );
    }
}

fn check_w60_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w60/cgroups.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "enforce_vault_no_swap") {
            if !s.contains("k3s.service") || !s.contains("containerd.service") {
                emit_w60(
                    ctx,
                    findings,
                    "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001",
                    Severity::High,
                    "cgroups.rs::enforce_vault_no_swap must set memory.swap.max=0 on k3s, docker & containerd",
                );
                break;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w60/host_ops.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_nic_affinity") {
            if !s.contains("\"autoneg\"") {
                emit_w60(
                    ctx,
                    findings,
                    "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001",
                    Severity::High,
                    "host_ops.rs::run_nic_affinity must disable pause autonegotiation via ethtool -A eno1 autoneg off",
                );
                break;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w60/disk_healer.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_disk_healer_tick") {
            if !s.contains("prune_dangling_pod_log_symlinks") {
                emit_w60(
                    ctx,
                    findings,
                    "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001",
                    Severity::High,
                    "disk_healer.rs::run_disk_healer_tick must prune dangling /var/log/pods symlinks",
                );
                break;
            }
        }
    }
}
