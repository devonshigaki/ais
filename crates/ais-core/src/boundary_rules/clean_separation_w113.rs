use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const MEROSS_MACS: [&str; 4] = [
    "c4:e7:ae:33:a0:b3",
    "c4:e7:ae:33:a0:ae",
    "c4:e7:ae:33:a5:bc",
    "c4:e7:ae:33:96:fd",
];

pub(super) fn check_w113_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    check_w113_configs(ctx, findings);
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w113_rust(ctx, prod, findings);
}

fn check_w113_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/host-configs/ufw-after-rules-docker-user.conf")
        || ctx
            .norm
            .ends_with("infra/host-configs/ufw-after6-rules-docker-user.conf"))
        && (!ctx.raw.contains("NEW,INVALID")
            || MEROSS_MACS
                .iter()
                .any(|m| !ctx.raw.to_ascii_lowercase().contains(m)))
    {
        emit(
            ctx,
            findings,
            "NET-IOT-UNIDIRECTIONAL-AND-STONITH-ARP-SCOPE-001",
            Severity::Critical,
            "DOCKER-USER must drop NEW,INVALID from all 3 Meross smart-plug MACs",
        );
    }
    if ctx
        .norm
        .ends_with("infra/host-configs/99-shigaki-sovereign.conf")
    {
        for req in [
            "net.ipv4.tcp_fastopen = 1",
            "net.ipv4.tcp_fastopen_blackhole_timeout_sec = 3600",
            "net.ipv4.conf.eno1.send_redirects = 0",
            "net.ipv4.conf.wlp4s0.send_redirects = 0",
            "net.ipv4.conf.eno1.accept_source_route = 0",
            "net.ipv4.conf.wlp4s0.accept_source_route = 0",
        ] {
            if !ctx.raw.contains(req) {
                emit(
                    ctx,
                    findings,
                    "NET-TFO-ORCONF-AND-BOOT-TCPMSS-001",
                    Severity::High,
                    &format!("99-shigaki-sovereign.conf missing '{req}'"),
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("infra/systemd/k3s-kubelet-reserve.yaml")
        && (ctx.raw.contains("--docker") || ctx.raw.contains("cri-dockerd"))
    {
        emit(
            ctx,
            findings,
            "K3S-NATIVE-CONTAINERD-NO-CRI-DOCKERD-001",
            Severity::Critical,
            "k3s config must remain native containerd without --docker/cri-dockerd",
        );
    }
    if ctx.norm.ends_with("infra/host-configs/fstab")
        && ctx.raw.contains("/dev/mapper/state_lv_crypt")
        && ctx
            .raw
            .lines()
            .any(|l| l.contains("/dev/mapper/state_lv_crypt") && l.trim_end().ends_with(" 0 2"))
    {
        emit(
            ctx,
            findings,
            "CHASSIS-UNLOCK-WAN-RECOVERY-AND-SYNC-FSCK-001",
            Severity::Critical,
            "state_lv_crypt fstab entry must use passno 0 (synchronous pre-mount e2fsck -p)",
        );
    }
}

fn check_w113_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "lookup_ip_by_mac_in_arp") {
            if !span.contains("eno1") || !span.contains("is_valid_lan_plug_ip") {
                emit(
                    ctx,
                    findings,
                    "NET-IOT-UNIDIRECTIONAL-AND-STONITH-ARP-SCOPE-001",
                    Severity::Critical,
                    "lookup_ip_by_mac_in_arp must scope strictly to eno1 and valid non-self/non-gw LAN IP",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "ensure_wg_tcpmss_mangle_rules") {
            if span.contains("/sys/class/net/{iface}") {
                emit(
                    ctx,
                    findings,
                    "NET-TFO-ORCONF-AND-BOOT-TCPMSS-001",
                    Severity::High,
                    "ensure_wg_tcpmss_mangle_rules must install WireGuard/Flannel TCPMSS unconditionally at boot",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
    {
        let missing_retry = !prod.contains("UNSEAL_WAN_RETRY_BACKOFF_SECS")
            || !prod.contains("is_transient_unseal_gate_status")
            || !prod.contains("recover_boot_and_start_services");
        let missing_fsck = !prod.contains("\"e2fsck\"") || !prod.contains("\"-p\"");
        if missing_retry || missing_fsck {
            emit(
                ctx,
                findings,
                "CHASSIS-UNLOCK-WAN-RECOVERY-AND-SYNC-FSCK-001",
                Severity::Critical,
                "chassis_vault.rs must include transient WAN retry backoff, recover_boot_and_start_services, and synchronous e2fsck -p",
            );
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
