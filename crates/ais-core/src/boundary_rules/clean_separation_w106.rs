use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w106_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) && !ctx.pallets.contains(&PalletKind::Core)
    {
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/helpers.rs") {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("fn install_reconciled_sqld_namespaces")
                && (!prod.contains("\"wallog\"") || !prod.contains("\"stats.json\""))
            {
                emit_w106(
                    ctx,
                    findings,
                    "DR-FAILBACK-SQLD-WALLOG-PURGE-001",
                    Severity::Critical,
                    "install_reconciled_sqld_namespaces must remove stale wallog and stats.json alongside data-wal/data-shm",
                );
            }
        }
    }
    if ctx
        .norm
        .ends_with("infra/systemd/server-power-tune.service")
    {
        let missing_before = !ctx
            .raw
            .contains("Before=sovereign-chassis-unlock.service k3s.service");
        let bad_net_wait =
            ctx.raw.contains("network.target") || ctx.raw.contains("network-online.target");
        let bad_default_deps = ctx.raw.contains("DefaultDependencies=no");
        if missing_before || bad_net_wait || bad_default_deps {
            emit_w106(
                ctx,
                findings,
                "SRV-POWERTUNE-BEFORE-LUKS-NO-NET-WAIT-001",
                Severity::High,
                "server-power-tune.service must run Before=sovereign-chassis-unlock.service k3s.service without network.target wait or DefaultDependencies=no",
            );
        }
    }
    if ctx.norm.ends_with("infra/k8s/03-databases.yaml")
        && ctx.raw.contains("vault server")
        && !ctx.raw.contains("address     = \"127.0.0.1:8200\"")
        && !ctx.raw.contains("address = \"127.0.0.1:8200\"")
    {
        emit_w106(
            ctx,
            findings,
            "K8S-VAULT-LOOPBACK-ISOLATION-001",
            Severity::Critical,
            "Vault TCP listener in 03-databases.yaml must remain pinned to pod loopback 127.0.0.1:8200",
        );
    }
}

fn emit_w106(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
