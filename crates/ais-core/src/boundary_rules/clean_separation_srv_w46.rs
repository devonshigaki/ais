use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w46_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_fc
        && (ctx.norm.ends_with("infra/terraform/stacks/gcp/main.tf")
            || ctx.norm.contains("w46/gcp_main.tf"))
    {
        check_tf_promoter_w46(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv {
        check_srv_silicon_and_promoter_w46(ctx, prod, findings);
    }
}

fn check_tf_promoter_w46(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(blk) = ctx
        .raw
        .split("module \"service_promoter\"")
        .nth(1)
        .and_then(|s| s.split("\n}\n").next())
    else {
        return;
    };
    let has_sa = blk.contains("service_account") && blk.contains("sovereign-promoter-sa");
    let has_secrets = blk.contains("secret_env_vars")
        && blk.contains("PROMOTER_SECRET")
        && blk.contains("SQLD_JWT_KEY");
    let has_env =
        blk.contains("env_vars") && blk.contains("GCP_PROJECT_ID") && blk.contains("WAL_BUCKET");
    let plaintext_secret = blk
        .split("env_vars")
        .nth(1)
        .and_then(|s| s.split('}').next())
        .is_some_and(|e| e.contains("PROMOTER_SECRET"));
    if !has_sa || !has_secrets || !has_env || plaintext_secret {
        findings.push(make_finding(
            "TF-PROMOTER-SECRET-MANAGER-AND-SA-PARITY-001",
            Severity::Critical,
            "Terraform module \"service_promoter\" must bind service_account (sovereign-promoter-sa), env_vars (GCP_PROJECT_ID, WAL_BUCKET), and secret_env_vars (PROMOTER_SECRET, SQLD_JWT_KEY) without plaintext secrets",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_silicon_and_promoter_w46(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("shigaki-gcp-promoter/src/gcp.rs")
        || ctx.norm.contains("w46/promoter_gcp.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_standby_namespace_dump") {
            let sends_x_ns = span.contains("\"x-namespace\"");
            let unconditionally_sets_localhost =
                !span.contains("starts_with(\"https://\")") && span.contains(".localhost");
            if !sends_x_ns || unconditionally_sets_localhost {
                findings.push(make_finding(
                    "PROMOTER-CLOUDRUN-X-NAMESPACE-NO-HOST-OVERRIDE-001",
                    Severity::Critical,
                    "fetch_standby_namespace_dump must pass x-namespace and must not override Host: {ns}.localhost on https:// / .run.app URLs (Cloud Run GFE returns 404)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.contains("w46/hw_telemetry.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "update_usb_endurance_ledger") {
            let uses_sdx_cmp = span.contains("!= \"sdg\"")
                || span.contains("== \"sdg\"")
                || span.contains("!= \"sdh\"")
                || span.contains("== \"sdh\"");
            if uses_sdx_cmp || !span.contains("SD_DR_UUID") || !span.contains("SD_RPO_UUID") {
                findings.push(make_finding(
                    "SRV-USB-ENDURANCE-UUID-NO-SDX-KEY-001",
                    Severity::High,
                    "hw_telemetry.rs::update_usb_endurance_ledger must resolve USB vaults by SD_DR_UUID/SD_RPO_UUID instead of hardcoded sdg/sdh device letters",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if !prod.contains("shigaki_hw_cmos_vbat_mv")
            || !prod.contains("shigaki_hw_pch_afterg3_power_on")
            || !prod.contains("shigaki_hw_cpu_bclk_mhz")
        {
            findings.push(make_finding(
                "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
                Severity::High,
                "hw_telemetry.rs must export Super-IO VBAT (shigaki_hw_cmos_vbat_mv), Z77 GEN_PMCON_3 (shigaki_hw_pch_afterg3_power_on), and TSC BCLK (shigaki_hw_cpu_bclk_mhz)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.contains("relocated/w46/host_ops.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
            if !span.contains("clamp_turbo_ratio_msr") && !span.contains("0x1AD") {
                findings.push(make_finding(
                    "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
                    Severity::High,
                    "host_ops.rs::run_power_tune must inspect and clamp MSR_TURBO_RATIO_LIMIT (0x1AD) when an OC profile programs >40x (e.g. 63x)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if ctx.raw.contains("Haswell 4C/8T") {
            findings.push(make_finding(
                "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
                Severity::Medium,
                "host_ops.rs must identify Ivy Bridge i7-3770K accurately instead of stale Haswell comment",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.contains("w46/verify_hw.rs")
    {
        if prod.contains("/proc/driver/rtc") && prod.contains("batt_status") {
            findings.push(make_finding(
                "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
                Severity::High,
                "verify/hardware.rs must not rely on /proc/driver/rtc batt_status (latch resets on AC); verify Super-IO VBAT mV and Z77 GEN_PMCON_3",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        for span in extract_all_rust_fn_spans(prod, None, "check_cpu_and_pg_limits") {
            if !span.contains("verify_silicon_boot_readiness") {
                findings.push(make_finding(
                    "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
                    Severity::High,
                    "verify/hardware.rs::check_cpu_and_pg_limits must invoke verify_silicon_boot_readiness (VBAT, GEN_PMCON_3, MSR 0x1AD <= 40x, OS MBR 0x80)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn srv_w46_smoke() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "relocated/w46/hw_telemetry.rs",
                "pub fn collect_hw_telemetry() {}\n",
            ),
            (
                "relocated/w46/verify_hw.rs",
                "fn f() { let _ = (\"/proc/driver/rtc\", \"batt_status\"); }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_srv_w46_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 2);
    }
}
