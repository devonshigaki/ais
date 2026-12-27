use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w114_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_psi_shedder") {
            if !span.contains("PSI_LOOP_MIN_INTERVAL_MS") {
                emit(
                    ctx,
                    findings,
                    "PSI-SHEDDER-POLLPRI-FLOOR-AND-DEDUP-001",
                    Severity::High,
                    "run_psi_shedder must enforce PSI_LOOP_MIN_INTERVAL_MS cadence floor against POLLPRI spin",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        && prod.contains("fn is_same_mount_dev(")
    {
        emit(
            ctx,
            findings,
            "PSI-SHEDDER-POLLPRI-FLOOR-AND-DEDUP-001",
            Severity::Medium,
            "chassis_vault.rs must reuse ops::nvme_ssd::is_same_block_device instead of duplicating is_same_mount_dev",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs")
        && (!prod.contains("is_cloud_mqtt_connected")
            || !prod.contains("shigaki_stonith_plug_cloud_mqtt_active"))
    {
        emit(
            ctx,
            findings,
            "STONITH-PERIODIC-PROM-AND-CLOUD-MQTT-ORACLE-001",
            Severity::High,
            "stonith.rs must expose official Meross OnlineStatus cloud_mqtt_active metric",
        );
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/telemetry.rs")
        && prod.contains("fn evaluate_prom_textfile_freshness(")
        && (!prod.contains("\"shigaki_stonith.prom\"")
            || !prod.contains("should_flag_systemone_cancels"))
    {
        emit(
            ctx,
            findings,
            "TELEMETRY-SYSTEMONE-4SLOT-STOICHIOMETRY-001",
            Severity::Medium,
            "verify/telemetry.rs must enforce shigaki_stonith.prom freshness and 4-slot systemone cancel stoichiometry",
        );
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        && prod.contains("fn check_docker_user_firewall(")
        && !prod.contains("validate_ufw_before_input_iot_rules")
    {
        emit(
            ctx,
            findings,
            "SELF-DEPLOY-HOSTCFG-AND-UFW-INPUT-IOT-001",
            Severity::Critical,
            "verify/security.rs must enforce ufw-before-input Meross L2 MAC DROP parity",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        && prod.contains("fn run_self_deploy(")
        && !prod.contains("sync_managed_host_configs")
    {
        emit(
            ctx,
            findings,
            "SELF-DEPLOY-HOSTCFG-AND-UFW-INPUT-IOT-001",
            Severity::High,
            "run_self_deploy must idempotently sync managed host configs (sysctl/resolved/asound)",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
