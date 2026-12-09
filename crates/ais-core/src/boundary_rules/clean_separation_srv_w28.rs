use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w28_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_world_writable_and_bounded_gunzip_w28(ctx, prod, findings);
    check_disk_healer_and_ups_w28(ctx, prod, findings);
    check_cf_deploy_node_test_w28(ctx, prod, findings);
}

fn check_world_writable_and_bounded_gunzip_w28(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let compact_all: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact_all.contains("from_mode(0o777)")
        || compact_all.contains("from_mode(0o666)")
        || compact_all.contains(".mode(0o777)")
        || compact_all.contains(".mode(0o666)")
    {
        findings.push(make_finding(
            "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001",
            Severity::Critical,
            "Production Rust must never create/chmod 0o777 or 0o666 world-writable directories or files (use 0o700 / 0o600)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("GzDecoder::new(")
            && (body.contains("io::copy(")
                || body.contains("stream_reader_into_child_stdin_checked("))
            && !body.contains(".take(")
            && !body.contains("take(")
        {
            findings.push(make_finding(
                "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001",
                Severity::High,
                format!("{fn_name} streams GzDecoder without a .take(MAX_*) decompression cap"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_disk_healer_and_ups_w28(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "poll_ssd_smart") {
        if !span.contains("evaluate_ssd_probe_streak") {
            findings.push(make_finding(
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
                Severity::High,
                "disk_healer::poll_ssd_smart must debounce active SSD SMART probe failures via evaluate_ssd_probe_streak",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "parse_smart_json") {
        if span.contains("ata_smart_attributes") && !span.contains("probe_ok") {
            findings.push(make_finding(
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
                Severity::High,
                "disk_healer::parse_smart_json must mark probe_ok=Some(0) on parse/missing-table errors instead of silent bypass",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if ctx.norm.ends_with("timers/ups.rs") || ctx.norm.contains("relocated/w28/ups") {
        for (fn_name, body) in iter_rust_fn_spans(prod) {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("Command::new(\"systemctl\")") {
                findings.push(make_finding(
                    "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
                    Severity::High,
                    format!("{fn_name} in timers/ups.rs must route systemctl via daemon::run_cmd_bounded"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_cf_deploy_node_test_w28(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "run_cf_deploy_worker_async") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"node\")") {
            findings.push(make_finding(
                "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001",
                Severity::High,
                "cf::run_cf_deploy_worker_async must execute `node --test` via daemon::run_cmd_bounded instead of untimed Command::new",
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
    fn w28_rules_detect_world_writable_unbounded_gunzip_smart_streak_ups_and_cf_node() {
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad_mode = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w28/dr_verify.rs"),
            "fn prep() { let _ = fs::Permissions::from_mode(0o777); }\n",
            &srv_pallets,
        );
        assert!(bad_mode
            .iter()
            .any(|f| f.rule_code == "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001"));

        let bad_gz = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w28/dr_verify.rs"),
            "fn ingest() { let g = GzDecoder::new(f); stream_reader_into_child_stdin_checked(g, c, \"x\"); }\n",
            &srv_pallets,
        );
        assert!(bad_gz
            .iter()
            .any(|f| f.rule_code == "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001"));

        let bad_ups = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w28/ups.rs"),
            "fn pid() { let _ = std::process::Command::new(\"systemctl\").output(); }\n",
            &srv_pallets,
        );
        assert!(bad_ups
            .iter()
            .any(|f| f.rule_code == "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001"));

        let bad_cf = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w28/cf.rs"),
            "async fn run_cf_deploy_worker_async() { let _ = Command::new(\"node\").arg(\"--test\").status(); }\n",
            &srv_pallets,
        );
        assert!(bad_cf
            .iter()
            .any(|f| f.rule_code == "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001"));

        if let Some(ctx) = RoundScanCtx::new(
            Path::new("relocated/w28/disk_healer.rs"),
            "relocated/w28/disk_healer.rs",
            "fn poll_ssd_smart() { let _ = check_smart_health(); }\n",
            &srv_pallets,
        ) {
            let mut out = Vec::new();
            check_srv_w28_rules(&ctx, &mut out);
            assert!(out
                .iter()
                .any(|f| f.rule_code == "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001"));
        }
    }
}
