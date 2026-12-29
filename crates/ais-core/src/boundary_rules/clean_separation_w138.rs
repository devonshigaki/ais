use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w138_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    if ctx.norm.ends_with("infra/tuning/models.ini") && ctx.raw.contains("PTQ1_0") {
        emit(
            ctx,
            findings,
            "SRV-MODEL-NO-CPU-FALLBACK-PTQ1-FTYPE-W138-003",
            Severity::High,
            "models.ini must not configure PTQ1_0 (ftype=143 CPU-fallback); use native CUDA Q2_0/TQ1_0/IQ4_XS/Q5_K_M/Q8_0",
        );
    }
    if ctx.norm.ends_with("infra/k8s/10-sovereign-drive.yaml") && !ctx.raw.contains("GOMAXPROCS") {
        emit(
            ctx,
            findings,
            "SRV-GO-K8S-GOMAXPROCS-CFS-ALIGN-W138-004",
            Severity::Medium,
            "10-sovereign-drive.yaml must set GOMAXPROCS=2 matching limits.cpu=2.0 to eliminate Go CFS throttling",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        && prod.contains("atomic_write_file")
        && prod.contains("/sys/block/")
        && prod.contains("retire_non_rotational_archive_hdd")
    {
        for span in
            super::extract_all_rust_fn_spans(prod, None, "retire_non_rotational_archive_hdd")
        {
            if span.contains("atomic_write_file") {
                emit(
                    ctx,
                    findings,
                    "SRV-SYSFS-DIRECT-WRITE-NO-TEMP-RENAME-W138-001",
                    Severity::High,
                    "sysfs pseudo-files under /sys/block/ forbid temp+rename; use direct fs::write in retire_non_rotational_archive_hdd",
                );
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/hw_reliability.rs")
        && prod.contains("fn query_single_drive_smart")
        && !prod.contains("PRO_SSD_BY_ID")
    {
        emit(
            ctx,
            findings,
            "SRV-ARCHIVE-FAILOVER-RELIABILITY-BIJECTION-W138-002",
            Severity::High,
            "hw_reliability.rs::query_single_drive_smart must map SSD-backed /archive failover to PRO_SSD_BY_ID",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/main.rs")
        && prod.contains("\"stress-test\"")
        && !prod.contains("\"bench-capacity\"")
    {
        emit(
            ctx,
            findings,
            "SRV-CAPACITY-BENCH-CLI-PARITY-W138-005",
            Severity::Medium,
            "shigaki-srv main.rs must register the repeatable bench-capacity CLI command",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
