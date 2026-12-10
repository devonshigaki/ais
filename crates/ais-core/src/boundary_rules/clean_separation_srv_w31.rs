use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w31_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".service") {
        check_systemd_oneshot_w31(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_crypto_sync_http_and_ssot_w31(ctx, prod, findings);
    check_fault_path_bounded_subproc_w31(ctx, prod, findings);
    check_telemetry_ups_zoh_and_sablier_diff_w31(ctx, prod, findings);
}

fn check_systemd_oneshot_w31(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    if raw.contains("Type=oneshot")
        && raw.contains("ExecStart=")
        && !raw.contains("TimeoutStartSec=")
    {
        findings.push(make_finding(
            "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
            Severity::High,
            format!(
                "{} is Type=oneshot without TimeoutStartSec= (systemd defaults to infinity, permanently wedging timers on hang)",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("sovereign-mail-cert-sync.service") || raw.contains("sync-mail-cert"))
        && (!raw.contains("MemorySwapMax=0")
            || (raw.contains("ProtectSystem=strict") && !raw.contains("/var/lib/shigaki-srv")))
    {
        findings.push(make_finding(
            "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
            Severity::High,
            "sovereign-mail-cert-sync.service must enforce MemorySwapMax=0 and include -/var/lib/shigaki-srv in ReadWritePaths= under ProtectSystem=strict",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if raw.contains("ProtectSystem=strict") {
        for line in raw.lines() {
            let t = line.trim();
            if let Some(paths) = t.strip_prefix("ReadWritePaths=") {
                let missing_dash = paths
                    .split_whitespace()
                    .any(|tok| tok.ends_with(".jsonl") && !tok.starts_with('-'));
                if missing_dash {
                    findings.push(make_finding(
                        "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
                        Severity::Medium,
                        format!(
                            "{} ReadWritePaths= references a .jsonl file without '-' optional prefix (causes 226/NAMESPACE startup failure if absent)",
                            ctx.norm
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}

fn check_crypto_sync_http_and_ssot_w31(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.contains("crates/shigaki-srv-common/")
        && (prod.contains("struct ZeroizingJson") || prod.contains("fn zeroize_json_value"))
    {
        findings.push(make_finding(
            "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
            Severity::High,
            format!(
                "{} defines duplicate ZeroizingJson/zeroize_json_value; import from shigaki_srv_common::security",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "http_sync_request") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("bearer.map(str::to_string)")
            || compact.contains("json_body.map(str::to_string)")
            || !compact.contains("without_url()")
        {
            findings.push(make_finding(
                "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
                Severity::High,
                "http_sync_request must wrap bearer/json_body/url in Zeroizing and strip URLs via e.without_url()",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "emit_edge_event") {
        if !span.contains("ZeroizingJson") || !span.contains("Zeroizing::new") {
            findings.push(make_finding(
                "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
                Severity::High,
                "telemetry_sink::emit_edge_event must wrap outbound API key payloads in ZeroizingJson + Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_fault_path_bounded_subproc_w31(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_fault_path = ctx.norm.ends_with("disk_healer.rs")
        || ctx.norm.ends_with("flipper.rs")
        || ctx.norm.ends_with("hw_telemetry.rs")
        || ctx.norm.contains("relocated/w31/fault_");
    if !is_fault_path {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let has_raw_non_timeout_cmd = compact
            .split("Command::new(")
            .skip(1)
            .any(|arg| !arg.starts_with("\"timeout\""));
        if has_raw_non_timeout_cmd {
            findings.push(make_finding(
                "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001",
                Severity::High,
                format!(
                    "{fn_name} in {} uses untimed raw Command::new(...) instead of run_cmd_bounded",
                    ctx.norm
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_telemetry_ups_zoh_and_sablier_diff_w31(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_ups_metrics") {
        if !span.contains("format_ups_unreachable_prom_with_state")
            || !span.contains("read_apc_ups_usb_devnum")
        {
            findings.push(make_finding(
                "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
                Severity::High,
                "timers/ups.rs::run_ups_metrics must preserve Zero-Order Hold load and usb_devnum via format_ups_unreachable_prom_with_state",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "warn_on_static_k8s_manifest_drift") {
        if !span.contains("has_meaningful_kubectl_diff_for_manifest") {
            findings.push(make_finding(
                "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
                Severity::High,
                "ops/host_ops.rs::warn_on_static_k8s_manifest_drift must filter Sablier replica drift via has_meaningful_kubectl_diff_for_manifest",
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
    fn w31_rules_detect_systemd_http_zeroize_fault_subproc_and_ups_zoh_regressions() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let svc_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/systemd/sovereign-mail-cert-sync.service"),
            "[Service]\nType=oneshot\nExecStart=/usr/local/bin/shigaki-srv sync-mail-cert\nProtectSystem=strict\nReadWritePaths=-/home/shigaki89/mail-cfg/ssl -/run\n",
            &pallets,
        );
        assert!(svc_bad
            .iter()
            .any(|f| f.rule_code == "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001"));

        let svc_good = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/systemd/sovereign-mail-cert-sync.service"),
            "[Service]\nType=oneshot\nTimeoutStartSec=180\nMemorySwapMax=0\nExecStart=/usr/local/bin/shigaki-srv sync-mail-cert\nProtectSystem=strict\nReadWritePaths=-/home/shigaki89/mail-cfg/ssl -/run -/var/lib/shigaki-srv\n",
            &pallets,
        );
        assert!(!svc_good
            .iter()
            .any(|f| f.rule_code == "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001"));

        let http_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/ops/mod.rs"),
            "pub(crate) fn http_sync_request(bearer: Option<&str>) { let bearer_owned = bearer.map(str::to_string); }\n",
            &pallets,
        );
        assert!(http_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001"));

        let fault_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/disk_healer.rs"),
            "fn cordon() { let _ = Command::new(\"k3s\").args([\"kubectl\", \"cordon\"]).status(); }\n",
            &pallets,
        );
        assert!(fault_bad
            .iter()
            .any(|f| f.rule_code == "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001"));

        let ups_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/timers/ups.rs"),
            "pub fn run_ups_metrics() -> bool { let _ = format_ups_unreachable_prom(); true }\n",
            &pallets,
        );
        assert!(ups_bad
            .iter()
            .any(|f| f.rule_code == "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001"));

        if let Some(ctx) = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/timers/ups.rs"),
            "crates/shigaki-srv/src/timers/ups.rs",
            "pub fn run_ups_metrics() -> bool { let _ = format_ups_unreachable_prom(); true }\n",
            &pallets,
        ) {
            let mut out = Vec::new();
            check_srv_w31_rules(&ctx, &mut out);
            assert!(out
                .iter()
                .any(|f| f.rule_code == "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001"));
        }
    }
}
