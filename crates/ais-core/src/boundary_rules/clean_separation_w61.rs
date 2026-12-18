use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w61_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w61_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/systemd/sovereign-autocode.timer")
        || ctx.norm.ends_with("/w61/sovereign-autocode.timer")
        || ctx.norm.ends_with("infra/k8s/00-namespace.yaml")
        || ctx.norm.ends_with("/w61/00-namespace.yaml")
        || ctx.norm.ends_with("infra/hardware/stock_specs.json")
        || ctx.norm.ends_with("/w61/stock_specs.json")
    {
        check_w61_configs(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w61_srv_rust(ctx, prod, findings);
}

fn emit_w61(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w61_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w61/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            let handles_zero_edit = s.contains("zero_edit_attempt");
            let handles_escalate = s.contains("StallVerdict::Escalate");
            let records_terminal_quarantine = s.contains("zero_edit_terminal");
            if handles_zero_edit && (!handles_escalate || !records_terminal_quarantine) {
                emit_w61(
                    ctx,
                    findings,
                    "AGT-AUTOCODE-ZERO-EDIT-ESCALATE-AND-QUARANTINE-001",
                    Severity::High,
                    "autocode.rs::run_autocode_cycle must honor StallVerdict::Escalate on zero-edit turns and record zero_edit_terminal quarantine before returning",
                );
                break;
            }
        }
    }
}

fn check_w61_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("sovereign-autocode.timer") {
        if ctx.raw.contains("OnUnitInactiveSec=30s") {
            emit_w61(
                ctx,
                findings,
                "AGT-AUTOCODE-ZERO-EDIT-ESCALATE-AND-QUARANTINE-001",
                Severity::High,
                "sovereign-autocode.timer must not spin every 30s (use >= 10min OnUnitInactiveSec to protect MLC SSD endurance)",
            );
        }
        return;
    }
    if ctx.norm.ends_with("00-namespace.yaml") {
        let has_com_80 = ctx.raw.contains("limits.cpu: \"80\"");
        let has_zap_24 = ctx.raw.contains("limits.cpu: \"24\"");
        let has_zap_16gi = ctx.raw.contains("limits.memory: 16Gi");
        if !has_com_80 || !has_zap_24 || !has_zap_16gi {
            emit_w61(
                ctx,
                findings,
                "SRV-K8S-FIVE-NS-QUOTA-SURGE-HEADROOM-001",
                Severity::High,
                "00-namespace.yaml must allocate limits.cpu: \"80\" for freshcredit-com and limits.cpu: \"24\" / 16Gi for zaplit to fit Sablier + RollingUpdate surge",
            );
        }
        return;
    }
    if ctx.norm.ends_with("stock_specs.json")
        && ctx.raw.contains("\"dr_ssd\"")
        && !ctx.raw.contains("\"expected_sata_gbps\": 3.0")
    {
        emit_w61(
            ctx,
            findings,
            "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001",
            Severity::Medium,
            "stock_specs.json must record expected_sata_gbps: 3.0 for dr_ssd on Z77 SATA-II",
        );
    }
}

fn check_w61_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w61/host_ops.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "tune_block_and_disk_apm") {
            if !s.contains("DR_SSD_BY_ID") || !s.contains("PRO_SSD_BY_ID") {
                emit_w61(
                    ctx,
                    findings,
                    "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001",
                    Severity::High,
                    "host_ops.rs::tune_block_and_disk_apm must propagate read_ahead_kb=256 to parent whole-disk sysfs queues for DR_SSD_BY_ID and PRO_SSD_BY_ID",
                );
                break;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w61/hardware.rs")
    {
        if prod.contains("\"llama-server-vu\"") {
            emit_w61(
                ctx,
                findings,
                "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001",
                Severity::High,
                "verify/hardware.rs must remove retired llama-server-vu from allowed_hot process whitelist",
            );
            return;
        }
        for s in extract_all_rust_fn_spans(prod, None, "check_dm_queue_alignment") {
            if !s.contains("DR_SSD_BY_ID") || !s.contains("PRO_SSD_BY_ID") {
                emit_w61(
                    ctx,
                    findings,
                    "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001",
                    Severity::High,
                    "verify/hardware.rs::check_dm_queue_alignment must verify parent whole-disk read_ahead_kb parity",
                );
                break;
            }
        }
    }
}
