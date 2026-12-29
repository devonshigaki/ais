use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w32_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        check_systemd_control_plane_noswap_w32(ctx, findings);
        return;
    }

    if ctx.norm.ends_with("09-prometheus.yaml") {
        check_prometheus_ups_alerts_w32(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_crypto_http_server_zeroize_w32(ctx, prod, findings);
    check_async_daemon_subproc_and_stdlib_w32(ctx, prod, findings);
    check_prometheus_sync_reload_w32(ctx, prod, findings);
}

fn check_systemd_control_plane_noswap_w32(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let is_control_plane = [
        "shigaki-srv.service",
        "server-sync.service",
        "disk-healer.service",
        "psi-load-shedder.service",
        "sovereign-epoch-heartbeat.service",
        "flipper-sentinel.service",
        "server-wifi-guardian.service",
        "sovereign-ups-metrics.service",
        "sovereign-treasury-monitor.service",
        "cf-meet-ddns.service",
    ]
    .iter()
    .any(|u| ctx.norm.ends_with(u));

    if is_control_plane && !raw.contains("MemorySwapMax=0") {
        findings.push(make_finding(
            "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
            Severity::High,
            format!(
                "{} must enforce MemorySwapMax=0 to prevent swap inversion and secret heap paging",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("psi-load-shedder.service")
        || ctx.norm.ends_with("sovereign-epoch-heartbeat.service"))
        && !raw.contains("OOMScoreAdjust=-500")
    {
        findings.push(make_finding(
            "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
            Severity::High,
            format!(
                "{} must set OOMScoreAdjust=-500 so OOM killer never evicts the shedder or fencing coordinator first",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if raw.contains("ProtectSystem=strict") {
        for line in raw.lines() {
            if let Some(paths) = line.trim().strip_prefix("ReadWritePaths=") {
                let missing_dash = paths
                    .split_whitespace()
                    .any(|tok| tok.starts_with("/run/") && !tok.starts_with('-'));
                if missing_dash {
                    findings.push(make_finding(
                        "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
                        Severity::Medium,
                        format!(
                            "{} ReadWritePaths= has /run/ path without '-' optional prefix",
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

fn check_prometheus_ups_alerts_w32(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    if !raw.contains("shigaki_ups_reachable == 0") || !raw.contains("shigaki_ups_on_battery == 1") {
        findings.push(make_finding(
            "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
            Severity::High,
            "09-prometheus.yaml must alert on both shigaki_ups_reachable == 0 and shigaki_ups_on_battery == 1",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_crypto_http_server_zeroize_w32(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "route_post") {
        if span.contains("/unwrap-unseal-share")
            && (!span.contains("ZeroizingJson")
                || !span.contains("write_secret_json_response_zeroizing"))
        {
            findings.push(make_finding(
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
                Severity::High,
                "promoter /unwrap-unseal-share must serialize Vault Shamir Share 2 via ZeroizingJson + write_secret_json_response_zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "handle_connection_with_deadline") {
        if span.contains("validate_http_request_framing_strict")
            && (!span.contains("Zeroizing::new(Vec::with_capacity")
                || !span.contains("Zeroizing<String>"))
        {
            findings.push(make_finding(
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
                Severity::High,
                "shigaki-gcp-promoter handle_connection_with_deadline must store inbound request buffer and headers in Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "read_framed_http_request_with_budget",
        "handle_http_conn",
        "read_http_alert_request_with_budget",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let handles_auth = span.contains("validate_http_request_framing_strict")
                || span.contains("x-governor-token")
                || span.contains("authorization")
                || span.contains("read_framed_http_request_from_buf");
            if handles_auth
                && (!span.contains("Zeroizing::new(Vec::with_capacity")
                    || !span.contains("Zeroizing<String>"))
            {
                findings.push(make_finding(
                    "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
                    Severity::High,
                    format!("{fn_name} must wrap inbound HTTP header buffers and auth tokens in Zeroizing"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for fn_name in ["handle_alert_conn", "run_server_sync"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if span.contains("ai-steward") && span.contains("\"--details\"") {
                findings.push(make_finding(
                    "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
                    Severity::High,
                    format!("{fn_name} must pipe incident JSON via --details-stdin rather than exposing it in --details argv"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_async_daemon_subproc_and_stdlib_w32(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_srv_src =
        ctx.norm.contains("crates/shigaki-srv/src/") || ctx.norm.contains("relocated/w32/");
    if !is_srv_src {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"chown\")")
            || compact.contains("Command::new(\"truncate\")")
            || compact.contains("Command::new(\"mountpoint\")")
        {
            findings.push(make_finding(
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
                Severity::High,
                format!("{fn_name} shells out to chown/truncate/mountpoint; use stdlib lchown/set_len or /proc/self/mountinfo"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    let is_critical_subproc_mod = ctx.norm.ends_with("daemon.rs")
        || ctx.norm.ends_with("psi.rs")
        || ctx.norm.ends_with("ops/steward.rs")
        || ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.ends_with("dr/mod.rs")
        || ctx.norm.ends_with("dr/verify.rs")
        || ctx.norm.ends_with("dr/backup.rs")
        || ctx.norm.ends_with("dr/crypto_io.rs")
        || ctx.norm.ends_with("chassis_vault.rs")
        || ctx.norm.contains("relocated/w32/async_")
        || ctx.norm.contains("relocated/w32/fault_");
    if !is_critical_subproc_mod {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if fn_name == "run_cmd_bounded" || fn_name == "run_async_cmd_bounded" {
            continue;
        }
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("tokio::process::Command::new(")
            && (!compact.contains("kill_on_drop(true)") || !compact.contains("timeout("))
        {
            findings.push(make_finding(
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
                Severity::High,
                format!("{fn_name} uses untimed tokio::process::Command::new instead of run_async_cmd_bounded / kill_on_drop+timeout"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
        let stripped = compact.replace("tokio::process::Command::new(", "");
        let has_raw_non_timeout = stripped
            .split("Command::new(")
            .skip(1)
            .any(|arg| !arg.starts_with("\"timeout\""))
            && !compact.contains("write_stdin_and_wait_checked(")
            && !compact.contains(".exec()");
        if has_raw_non_timeout {
            findings.push(make_finding(
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
                Severity::High,
                format!("{fn_name} uses untimed raw Command::new instead of run_cmd_bounded / Command::new(\"timeout\") / write_stdin_and_wait_checked_bounded"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_prometheus_sync_reload_w32(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "sync_live_prometheus_config_and_reload") {
        if !span.contains("read_live_prometheus_config_sha") {
            findings.push(make_finding(
                "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
                Severity::High,
                "sync_live_prometheus_config_and_reload must wait for kubelet ConfigMap sha256sum sync before POST /-/reload",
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
    fn w32_rules_detect_http_server_zeroize_noswap_async_subproc_and_prom_ups() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let share_src = "async fn route_post() { if path == \"/unwrap-unseal-share\" { write_json_response(s, 200, \"OK\", &json!({\"status\":\"unwrapped\",\"share\":&*share}), true).await; } }\n";
        let ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-gcp-promoter/src/http.rs"),
            "crates/shigaki-gcp-promoter/src/http.rs",
            share_src,
            &pallets,
        )
        .unwrap();
        let mut share_bad = Vec::new();
        check_srv_w32_rules(&ctx, &mut share_bad);
        assert!(share_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001"));

        let noswap_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/systemd/psi-load-shedder.service"),
            "[Service]\nType=simple\nMemorySwapMax=0\nExecStart=/usr/local/bin/shigaki-srv shedder\n",
            &pallets,
        );
        assert!(noswap_bad
            .iter()
            .any(|f| f.rule_code == "SYSTEMD-CONTROL-PLANE-NOSWAP-001"));

        let async_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/daemon.rs"),
            "async fn check_systemd_and_prom_alerts() { let _ = tokio::process::Command::new(\"k3s\").output().await; }\n",
            &pallets,
        );
        assert!(async_bad
            .iter()
            .any(|f| f.rule_code == "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001"));

        let prom_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/k8s/09-prometheus.yaml"),
            "rules:\n  - alert: UpsOverloadMarginThin\n    expr: shigaki_ups_power_watts > 280\n",
            &pallets,
        );
        assert!(prom_bad
            .iter()
            .any(|f| f.rule_code == "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001"));
    }
}
