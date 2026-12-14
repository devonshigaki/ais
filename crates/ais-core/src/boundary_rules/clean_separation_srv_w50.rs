use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w50_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    if !is_srv {
        return;
    }

    check_srv_configs_w50(ctx, findings);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_srv_rust_w50(ctx, prod, findings);
}

fn check_srv_configs_w50(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || ctx.norm.ends_with("/w50/failover-worker.js")
    {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if t.contains("const maxMs = planned ?") && t.contains("1800000") {
                findings.push(make_finding(
                    "SRV-EPOCH-GRACE-STOPS-HEARTBEAT-BEFORE-POST-001",
                    Severity::Critical,
                    "failover-worker.js handleEpochGrace must allow planned ? 5400000 (90m) instead of capping at 1800000 (30m)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("infra/host-configs/hdparm.conf")
        || ctx.norm.ends_with("/w50/hdparm.conf")
    {
        let has_sdx = ctx.raw.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("/dev/sd")
        });
        if has_sdx || !ctx.raw.contains("/dev/disk/by-id/ata-") {
            findings.push(make_finding(
                "SRV-HDPARM-BY-ID-NO-SDX-LETTER-COLLISION-001",
                Severity::Critical,
                "hdparm.conf must use immutable /dev/disk/by-id/ata-* paths for standby HDDs only (never /dev/sdX)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("infra/host-configs/99-apc-ups.rules")
        || ctx.norm.ends_with("/w50/99-apc-ups.rules")
    {
        let has_cps_wildcard = ctx.raw.contains("ATTR{idVendor}==\"0764\", GROUP=\"nut\"")
            && ctx.raw.contains("ATTRS{idVendor}==\"0764\", GROUP=\"nut\"");
        if !has_cps_wildcard {
            findings.push(make_finding(
                "SRV-UPS-CPS-WILDCARD-HID-AND-USB-DEVNUM-001",
                Severity::High,
                "99-apc-ups.rules must match all CyberPower 0764:* USB HID PIDs with GROUP=\"nut\" and power/control=on",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_rust_w50(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs") || ctx.norm.ends_with("/w50/psi.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_epoch_grace") {
            let stops_hb =
                span.contains("sovereign-epoch-heartbeat.service") && span.contains("\"stop\"");
            let hb_pos = span
                .find("sovereign-epoch-heartbeat.service")
                .unwrap_or(usize::MAX);
            let post_pos = span.find("http_post_json_async").unwrap_or(0);
            if !stops_hb || hb_pos > post_pos || !prod.contains("clamp(30, 5400)") {
                findings.push(make_finding(
                    "SRV-EPOCH-GRACE-STOPS-HEARTBEAT-BEFORE-POST-001",
                    Severity::Critical,
                    "psi.rs::run_epoch_grace must stop sovereign-epoch-heartbeat.service BEFORE posting /epoch-grace and support 5400s planned maintenance",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        || ctx.norm.ends_with("/w50/security.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !span.contains("\"hdparm.conf\"") {
                findings.push(make_finding(
                    "SRV-HDPARM-BY-ID-NO-SDX-LETTER-COLLISION-001",
                    Severity::High,
                    "verify/security.rs::check_live_repo_parity must enforce /etc/hdparm.conf parity",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/timers/ups.rs")
        || ctx.norm.ends_with("/w50/ups.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "is_supported_hid_ups_usb") {
            if !span.contains("\"0764\"") || !span.contains("is_ascii_hexdigit") {
                findings.push(make_finding(
                    "SRV-UPS-CPS-WILDCARD-HID-AND-USB-DEVNUM-001",
                    Severity::High,
                    "timers/ups.rs::is_supported_hid_ups_usb must accept any valid CyberPower 0764:* HID product ID",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w50/host_ops.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_rtx3060_cutover") {
            if !span.contains("\"*nvidia*470*\"")
                || !span.contains("nvidia-driver-580-server")
                || !span.contains("cuda-nvcc-12-8")
            {
                findings.push(make_finding(
                    "SRV-RTX3060-CUTOVER-SERVER-DRIVER-CUDA128-AND-AMPERE-THERMALS-001",
                    Severity::Critical,
                    "host_ops.rs::run_rtx3060_cutover must purge '*nvidia*470*', install headless nvidia-driver-580-server + cuda-nvcc-12-8, and promote staged sm_86 binaries",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        || ctx.norm.ends_with("/w50/gpu_governor.rs")
    {
        if !prod.contains("fn evaluate_gpu_thermal_state")
            || !prod.contains("(78.0, 86.0)")
            || !prod.contains("is_ampere")
        {
            findings.push(make_finding(
                "SRV-RTX3060-CUTOVER-SERVER-DRIVER-CUDA128-AND-AMPERE-THERMALS-001",
                Severity::Critical,
                "gpu_governor.rs must differentiate Ampere (78C/86C) vs Kepler (68C/82C) via evaluate_gpu_thermal_state",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || ctx.norm.ends_with("/w50/chassis_vault.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "unlock_chassis_vault") {
            if !span.contains("unlock_and_mount_pro_ssd_if_present")
                || !prod.contains("\"/mnt/pro_ssd\"")
            {
                findings.push(make_finding(
                    "SRV-PRO-SSD-LUKS2-CHASSIS-MOUNT-AND-PCIE-X16-001",
                    Severity::High,
                    "chassis_vault.rs::unlock_chassis_vault must unlock/mount Samsung 840 PRO LUKS2 vault at /mnt/pro_ssd via unlock_and_mount_pro_ssd_if_present",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w50/verify_hw.rs")
    {
        if prod.contains("verify_silicon_boot_readiness(")
            && !prod.contains("evaluate_ampere_pcie_x16")
        {
            findings.push(make_finding(
                "SRV-PRO-SSD-LUKS2-CHASSIS-MOUNT-AND-PCIE-X16-001",
                Severity::High,
                "verify/hardware.rs::verify_silicon_boot_readiness must validate RTX 3060 PCIe 3.0 x16 via evaluate_ampere_pcie_x16",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.contains("crates/shigaki-srv") || ctx.norm.ends_with("/w50/srv_bleed.rs") {
        let fc_use = ["use ", "fresh", "credit_"].concat();
        let fc_ext = ["extern crate ", "fresh", "credit"].concat();
        if prod.contains(&fc_use) || prod.contains(&fc_ext) {
            findings.push(make_finding(
                "CLEAN-REPO-SEPARATION-SHIGAKI-SRV-HOST-ISOLATION-001",
                Severity::Critical,
                "shigaki-srv must remain cleanly separated without importing commercial product crates",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn srv_w50_smoke() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "relocated/w50/psi.rs",
                "pub fn run_epoch_grace() { let _ = http_post_json_async(); }\n",
            ),
            (
                "relocated/w50/hdparm.conf",
                "/dev/sdd {\n  spindown_time = 120\n}\n",
            ),
            (
                "relocated/w50/ups.rs",
                "pub fn is_supported_hid_ups_usb(v: &str, p: &str) -> bool { v == \"051d\" }\n",
            ),
            (
                "relocated/w50/host_ops.rs",
                "pub fn run_rtx3060_cutover() -> bool { apt_install(\"nvidia-driver-570\"); true }\n",
            ),
            (
                "relocated/w50/chassis_vault.rs",
                "fn unlock_chassis_vault() { unlock_and_mount_dr_ssd_if_present(); }\n",
            ),
            (
                "relocated/w50/srv_bleed.rs",
                "use freshcredit_adapters::DatabaseConfig;\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_srv_w50_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 6);
    }
}
