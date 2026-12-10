use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w35_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".rules") {
        check_apc_ups_udev_w35(ctx, findings);
        return;
    }
    if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_prom_symptoms_w35(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w35/");
    if !is_srv_crates {
        return;
    }

    check_common_atomic_sha_ssot_w35(ctx, prod, findings);
    check_ups_settle_and_bidir_udev_w35(ctx, prod, findings);
    check_ai_gsd_verified_persistence_w35(ctx, prod, findings);
    check_steward_cooler_etc_parity_w35(ctx, prod, findings);
}

fn check_apc_ups_udev_w35(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("99-apc-ups.rules") {
        return;
    }
    let has_racy_start = ctx.raw.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#')
            && (t.contains("RUN+=\"/bin/systemctl") || t.contains("RUN+=\"systemctl"))
            && t.contains("nut-driver@apc")
    });
    if has_racy_start {
        findings.push(make_finding(
            "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
            Severity::High,
            "99-apc-ups.rules must not invoke systemctl start nut-driver@apc on USB add (races in-process libusb reconnect)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_prom_symptoms_w35(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("09-prometheus.yaml") && !ctx.norm.contains("relocated/w35/") {
        return;
    }
    if !ctx.raw.contains("UpsOnBattery") && !ctx.raw.contains("UpsLowBatteryImminentShutdown") {
        return;
    }
    if !ctx.raw.contains("UpsLowBatteryImminentShutdown")
        || !ctx.raw.contains("DiskSmartProbeOrHealerDegraded")
        || !ctx.raw.contains("UsbVaultUnexpectedlyDetached")
    {
        findings.push(make_finding(
            "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
            Severity::High,
            "09-prometheus.yaml must alert on UpsLowBatteryImminentShutdown, DiskSmartProbeOrHealerDegraded, and UsbVaultUnexpectedlyDetached",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_common_atomic_sha_ssot_w35(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.contains("crates/shigaki-srv-common/src/") {
        if ctx.norm.ends_with("lib.rs")
            && prod.contains("pub mod shigv2;")
            && !prod.contains("#[cfg(all(not(target_arch = \"bpf\"), feature = \"shigv2\"))]")
        {
            findings.push(make_finding(
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
                Severity::High,
                "shigaki-srv-common::shigv2 must be gated with #[cfg(all(not(target_arch = \"bpf\"), feature = \"shigv2\"))]",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if (ctx.norm.ends_with("timers/mod.rs") || ctx.norm.contains("relocated/w35/timers_mod.rs"))
        && (prod.contains("fn atomic_write_file(") || !prod.contains("atomic_write_file_mode"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            Severity::High,
            "timers/mod.rs must re-export shigaki_srv_common::shigv2::atomic_write_file_mode as atomic_write_file",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w35/wal_stream.rs"))
        && (prod.contains("fn sha256_file_hex(")
            || !prod.contains("shigaki_srv_common::shigv2::sha256_file_hex"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            Severity::High,
            "timers/wal_stream.rs must re-export shigaki_srv_common::shigv2::sha256_file_hex",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("ops/gcs_vault.rs") || ctx.norm.contains("relocated/w35/gcs_vault.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sha256_hex_str") {
            if !span.contains("shigaki_srv_common::shigv2::sha256_hex") {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
                    Severity::High,
                    "ops/gcs_vault.rs::sha256_hex_str must delegate to shigaki_srv_common::shigv2::sha256_hex",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (ctx.norm.ends_with("gpu_governor.rs")
        || ctx.norm.ends_with("ops/alerts.rs")
        || ctx.norm.contains("relocated/w35/alerts.rs"))
        && prod.contains("fn write_all_bounded_with(")
    {
        findings.push(make_finding(
            "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            Severity::High,
            "gpu_governor.rs and ops/alerts.rs must use crate::ops::write_all_bounded_with instead of duplicating it",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ups_settle_and_bidir_udev_w35(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "ensure_nut_driver_usb_fd_live") {
        let p_wait = span.find("wait_for_in_process_usb_reconnect(");
        let p_rst = span.find("restart_nut_driver_with_cooldown(");
        if p_wait.is_none() || matches!((p_wait, p_rst), (Some(w), Some(r)) if w > r) {
            findings.push(make_finding(
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
                Severity::High,
                "ensure_nut_driver_usb_fd_live must await wait_for_in_process_usb_reconnect before restart_nut_driver_with_cooldown",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "check_systemd_and_udev_parity") {
        if !span.contains("find_untracked_live_udev_rules(") || !span.contains("99-apc-ups.rules") {
            findings.push(make_finding(
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
                Severity::High,
                "check_systemd_and_udev_parity must enforce bidirectional udev parity via find_untracked_live_udev_rules and check 99-apc-ups.rules",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
fn check_ai_gsd_verified_persistence_w35(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_db_sandbox") {
        if let Some(idx) = span.find("if verified") {
            let tail = &span[idx..];
            if let Some(call_idx) = tail.find("record_finding(") {
                let after = &tail[call_idx..];
                if let Some(close) = after.find(')') {
                    let args = &after[..close];
                    if args.contains("false") && !args.contains("true") {
                        findings.push(make_finding(
                            "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
                            Severity::High,
                            "run_db_sandbox must record EXPLAIN-verified rollbacks with verified=true",
                            ctx.file.to_path_buf(),
                            1,
                        ));
                        break;
                    }
                }
            }
        }
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("UPDATEadmin_findingsSETverified=0WHEREkind='db_sandbox'ANDverified=1;") {
        findings.push(make_finding(
            "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
            Severity::High,
            "run_ai_gsd legacy cleanup must scope verified=0 demotion to AND title LIKE 'Verified index on %'",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_steward_cooler_etc_parity_w35(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_hue_flash_red") {
        let p_led = span.find("set_cooler_led_hex(\"ff0000\")");
        let p_tok = span.find("resolve_hue_token()");
        let p_ca = span.find("hue_ca_path()");
        let bad_order = p_led.is_none()
            || matches!((p_led, p_tok), (Some(l), Some(t)) if l > t)
            || matches!((p_led, p_ca), (Some(l), Some(c)) if l > c);
        if bad_order {
            findings.push(make_finding(
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
                Severity::High,
                "run_hue_flash_red must trigger set_cooler_led_hex(\"ff0000\") before optional Hue token/CA checks",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "run_ai_steward") {
        if span.contains("run_hue_flash_red()")
            && (!span.contains("hue_ca_path().is_some()")
                || !span.contains("resolve_hue_token().is_some()"))
        {
            findings.push(make_finding(
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
                Severity::High,
                "run_ai_steward must gate opportunistic run_hue_flash_red() on hue_ca_path().is_some() && resolve_hue_token().is_some()",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_name in [
        "hue_ca_path",
        "read_governor_api_token",
        "load_alert_bridge_token",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !span.contains("resolve_host_etc_path(") {
                findings.push(make_finding(
                    "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
                    Severity::High,
                    format!("{fn_name} must resolve /etc/shigaki-srv/ first with /etc/freshcredit/ fallback via resolve_host_etc_path"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "validate_secret_dir_entry_mode") {
        if !span.contains("/etc/shigaki-srv") || !span.contains("hue_bridge_ca.pem") {
            findings.push(make_finding(
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
                Severity::High,
                "validate_secret_dir_entry_mode must support /etc/shigaki-srv/governor.env (0640) and hue_bridge_ca.pem (0644)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w35_rules_catch_ssot_ups_settle_gsd_verified_and_steward_etc_prom_regressions() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut ssot_bad = Vec::new();
        let ssot_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/timers/mod.rs"),
            "crates/shigaki-srv/src/timers/mod.rs",
            "pub(crate) fn atomic_write_file(_d: &Path, _c: &[u8], _m: u32) -> std::io::Result<()> { Ok(()) }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w35_rules(&ssot_ctx, &mut ssot_bad);
        assert!(ssot_bad
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001"));

        let mut ups_bad = Vec::new();
        let ups_ctx = RoundScanCtx::new(
            Path::new("infra/host-configs/99-apc-ups.rules"),
            "infra/host-configs/99-apc-ups.rules",
            "ACTION==\"add\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", RUN+=\"/bin/systemctl start --no-block nut-driver@apc.service\"\n",
            &pallets,
        )
        .unwrap();
        check_srv_w35_rules(&ups_ctx, &mut ups_bad);
        assert!(ups_bad
            .iter()
            .any(|f| f.rule_code == "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001"));

        let mut gsd_bad = Vec::new();
        let gsd_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ai_gsd.rs"),
            "crates/shigaki-srv/src/ai_gsd.rs",
            "pub fn run_ai_gsd() { let _ = sqlite_exec(\"UPDATE admin_findings SET verified=0 WHERE kind='db_sandbox' AND verified=1;\"); }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w35_rules(&gsd_ctx, &mut gsd_bad);
        assert!(gsd_bad
            .iter()
            .any(|f| f.rule_code == "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001"));

        let mut prom_bad = Vec::new();
        let prom_ctx = RoundScanCtx::new(
            Path::new("infra/k8s/09-prometheus.yaml"),
            "infra/k8s/09-prometheus.yaml",
            "- alert: UpsOnBattery\n  expr: shigaki_ups_on_battery == 1\n",
            &pallets,
        )
        .unwrap();
        check_srv_w35_rules(&prom_ctx, &mut prom_bad);
        assert!(prom_bad
            .iter()
            .any(|f| f.rule_code == "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001"));
    }
}
