use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w119_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if ctx.norm.ends_with("crates/shigaki-srv/src/audio.rs")
        && prod.contains("fn is_quiet_hours_for_hour(")
        && (!prod.contains("!(5..21)")
            || !prod.contains("America/Los_Angeles")
            || !prod.contains("is_quiet_hours_now_pst"))
    {
        emit(
            ctx,
            findings,
            "QUIET-HOURS-PST-9TO5-UNIFIED-HUE-AND-AUDIO-001",
            Severity::High,
            "audio.rs must enforce 9PM-5AM America/Los_Angeles (!(5..21)) quiet hours across audio & Hue",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs") {
        if prod.contains("fn xy_to_rgb_hex(")
            && (!prod.contains("project_xy_onto_srgb_gamut")
                || !prod.contains("hs_to_rgb_hex")
                || !prod.contains("select_live_hue_rgb_hex")
                || !prod.contains("OFFICE_HUE_LIGHT_IDS"))
        {
            emit(
                ctx,
                findings,
                "COLORIMETRY-HUE-MAXNORM-NO-PINK-SHIFT-001",
                Severity::Medium,
                "daemon.rs must project CIE 1931 xy onto sRGB gamut, support hs mode, and follow strictly Office Hue lights",
            );
        }
        if prod.contains("fn build_gigabyte_fusion2_zone_sram_packets(")
            && (!prod.contains("GIGABYTE_RGB_I2C_ADDRS")
                || !prod.contains("i2c_rdwr_read_4bytes")
                || extract_all_rust_fn_spans(
                    prod,
                    None,
                    "build_gigabyte_fusion2_zone_sram_packets",
                )
                .into_iter()
                .any(|s| s.contains("0xAA")))
        {
            emit(
                ctx,
                findings,
                "GPU-RGB-STOP-FRAMED-MULTIADDR-SRAM-ONLY-001",
                Severity::Critical,
                "daemon.rs must use STOP-framed nmsgs=1 I2C across Gigabyte Ampere addrs with zero 0xAA EEPROM saves",
            );
        }
        if prod.contains("async fn check_systemd_and_prom_alerts(")
            && !prod.contains("is_transient_systemd_run_unit")
        {
            emit(
                ctx,
                findings,
                "QUIET-HOURS-PST-9TO5-UNIFIED-HUE-AND-AUDIO-001",
                Severity::High,
                "daemon.rs must ignore transient run-u*/run-r* systemd-run units to prevent false night flashes",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        && prod.contains("fn sync_managed_host_configs(")
        && !prod.contains("enable-linger")
    {
        emit(
            ctx,
            findings,
            "HOST-SYSTEMD-USER-LINGER-NO-LOGIND-CHURN-001",
            Severity::Medium,
            "sync_managed_host_configs must enable-linger for shigaki89 to prevent user@1000.service SSH churn",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
