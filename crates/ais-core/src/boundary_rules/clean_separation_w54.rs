use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w54_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/host-configs/smartd.conf")
        || ctx.norm.ends_with("/w54/smartd.conf")
    {
        if !ctx.raw.contains("S12SNEAD311970W") {
            emit_w54(
                ctx,
                findings,
                "SRV-PRO-SSD-MOUNT-GUARD-AND-SMART-PARITY-001",
                Severity::High,
                "infra/host-configs/smartd.conf must monitor Samsung 840 PRO S12SNEAD311970W by-id",
            );
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w54_srv_rust_hardware(ctx, prod, findings);
    check_w54_srv_rust_storage_and_ratchet(ctx, prod, findings);
}

fn emit_w54(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w54_srv_rust_hardware(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/flipper.rs")
        || ctx.norm.ends_with("/w54/flipper.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "evaluate_pam_gate") {
            if !s.contains("usb_id_path_matches_trusted_port") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-PCIE-ROOTPORT-TOPOLOGY-INVARIANCE-001",
                    Severity::Critical,
                    "flipper.rs::evaluate_pam_gate must verify Flipper USB path via root-port-invariant usb_id_path_matches_trusted_port",
                );
                break;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_wan_failover_tick") {
            if s.contains("\"wlp4s0\"") || !s.contains("resolve_primary_wlan_iface") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-WLAN-DYNAMIC-IFACE-DISCOVERY-001",
                    Severity::High,
                    "flipper.rs::run_wan_failover_tick must resolve WLAN interface dynamically via resolve_primary_wlan_iface",
                );
                break;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        || ctx.norm.ends_with("/w54/security.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "check_docker_firewall_and_iface") {
            if s.contains("wlp4s0") && !s.contains("resolve_primary_wlan_iface") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-WLAN-DYNAMIC-IFACE-DISCOVERY-001",
                    Severity::High,
                    "verify/security.rs::check_docker_firewall_and_iface must use resolve_primary_wlan_iface",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.ends_with("/w54/hw_telemetry.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "detect_ups_on_asmedia_xhci") {
            if !s.contains("0000:00:1c.2") || !s.contains("0000:00:1c.7") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-PCIE-ROOTPORT-TOPOLOGY-INVARIANCE-001",
                    Severity::High,
                    "hw_telemetry.rs::detect_ups_on_asmedia_xhci must check immutable Z77 root ports 0000:00:1c.2 and 0000:00:1c.7",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w54/daemon.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "build_gigabyte_rtx3060_sram_packets") {
            if s.contains("0xAA") && !s.contains("Never emits 0xAA") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-GPU-I2C-RGB-FLASH-WEAR-AND-HANDSHAKE-001",
                    Severity::Critical,
                    "Gigabyte RTX 3060 RGB packets must update volatile SRAM only (never emit 0xAA EEPROM save)",
                );
                break;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "set_cooler_led_hex") {
            if !s.contains("set_gigabyte_gpu_led_hex") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-GPU-I2C-RGB-FLASH-WEAR-AND-HANDSHAKE-001",
                    Severity::High,
                    "daemon.rs::set_cooler_led_hex must sync Gigabyte RTX 3060 via set_gigabyte_gpu_led_hex",
                );
                break;
            }
        }
    }
}

fn check_w54_srv_rust_storage_and_ratchet(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/pro_ssd.rs")
        || ctx.norm.ends_with("/w54/pro_ssd.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_pro_ssd_forensic_recover") {
            if !s.contains("validate_forensic_vault_mounts") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-PRO-SSD-MOUNT-GUARD-AND-SMART-PARITY-001",
                    Severity::Critical,
                    "run_pro_ssd_forensic_recover must guard /srv/samsung_raid0 and /mnt/dr_ssd via validate_forensic_vault_mounts",
                );
                break;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w54/beta_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_and_traefik") {
            if !s.contains("\"infra/host-configs/smartd.conf\"") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-PRO-SSD-MOUNT-GUARD-AND-SMART-PARITY-001",
                    Severity::High,
                    "sync_live_systemd_and_traefik must sync infra/host-configs/smartd.conf -> /etc/smartd.conf",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w54/host_ops.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_rtx3060_cutover") {
            if !s.contains("\"unhold\"") || !s.contains("--allow-change-held-packages") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-RTX3060-APT-HOLD-AND-POWERTUNE-PARITY-001",
                    Severity::High,
                    "run_rtx3060_cutover must unhold legacy nvidia-470 packages before purging",
                );
                break;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
            if !s.contains("read_cached_ups_nominal_watts") || !s.contains("\"0x1b21\"") {
                emit_w54(
                    ctx,
                    findings,
                    "SRV-RTX3060-APT-HOLD-AND-POWERTUNE-PARITY-001",
                    Severity::High,
                    "run_power_tune must align RTX 3060 power cap with read_cached_ups_nominal_watts and lock PCI 0x10de/0x1b21 power/control=on",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("xtask/src/hw_ratchet.rs") || ctx.norm.ends_with("/w54/hw_ratchet.rs") {
        for s in extract_all_rust_fn_spans(prod, None, "validate_physical_roofline") {
            if s.contains("\"pro_ssd\" => 310.0") || !s.contains("pro_ssd_roofline_for_link") {
                emit_w54(
                    ctx,
                    findings,
                    "AUTO-ROOFLINE-DYNAMIC-SATA-LINK-004",
                    Severity::High,
                    "hw_ratchet::validate_physical_roofline must scale pro_ssd ceiling dynamically by SATA link speed via pro_ssd_roofline_for_link",
                );
                break;
            }
        }
    }
}
