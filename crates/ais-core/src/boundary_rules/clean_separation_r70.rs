use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round70_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_srv {
        return;
    }
    if norm.ends_with(".service") {
        check_oneshot_start_limit_r70(file, content, findings);
        return;
    }
    if norm.ends_with("09-prometheus.yaml") || norm.contains("holdout_r70_prom") {
        check_prometheus_alerts_r70(file, content, findings);
        return;
    }
    if norm.ends_with(".rs") {
        let prod = strip_rust_tests_and_comments(content);
        check_rust_r70(file, &norm, &prod, findings);
    }
}

fn check_oneshot_start_limit_r70(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("Type=oneshot") {
        return;
    }
    let interval_s = content.lines().find_map(|l| {
        l.trim()
            .strip_prefix("StartLimitIntervalSec=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    let burst = content.lines().find_map(|l| {
        l.trim()
            .strip_prefix("StartLimitBurst=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    });
    if let (Some(iv), Some(b)) = (interval_s, burst) {
        if iv >= 900 && b <= 3 {
            findings.push(make_finding(
                "SYSTEMD-ONESHOT-STARTLIMIT-WINDOW-001",
                Severity::High,
                "Type=oneshot systemd units must not combine StartLimitIntervalSec>=900 with StartLimitBurst<=3 (manual runs poison scheduled timer starts per systemd.unit(5))",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_prometheus_alerts_r70(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("shigaki_archive_scrub_ok")
        || !content.contains("shigaki_dr_secondary_mirror_ok")
        || !content.contains("shigaki_edge_cloud_unwrap_ok")
    {
        findings.push(make_finding(
            "PROM-CRITICAL-DR-AND-KMS-ALERT-COVERAGE-001",
            Severity::High,
            "09-prometheus.yaml must alert on shigaki_archive_scrub_ok == 0, shigaki_dr_secondary_mirror_ok == 0, and shigaki_edge_cloud_unwrap_ok == 0",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r70(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    check_rust_r70_prom(file, norm, prod, findings);
    check_rust_r70_security(file, norm, prod, findings);
    check_rust_r70_psi(file, norm, prod, findings);
}

fn check_rust_r70_prom(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("host_ops.rs") || norm.contains("holdout_r70_host_ops") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_self_deploy") {
            if fn_body.contains("sync_live_systemd_and_traefik")
                && !fn_body.contains("sync_live_prometheus_config_and_reload")
            {
                findings.push(make_finding(
                    "SRV-K8S-PROM-LIFECYCLE-RELOAD-AND-RULE-VERIFY-001",
                    Severity::High,
                    "self-deploy must reconcile 09-prometheus.yaml and trigger /-/reload via sync_live_prometheus_config_and_reload",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("telemetry.rs") || norm.contains("holdout_r70_telemetry") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_prometheus_cluster") {
            if !fn_body.contains("evaluate_prometheus_rules") {
                findings.push(make_finding(
                    "SRV-K8S-PROM-LIFECYCLE-RELOAD-AND-RULE-VERIFY-001",
                    Severity::High,
                    "verify/telemetry.rs check_prometheus_cluster must verify /api/v1/rules via evaluate_prometheus_rules",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_baton_and_node_exporter") {
            if !fn_body.contains("evaluate_prom_textfile_freshness") {
                findings.push(make_finding(
                    "PROM-CRITICAL-DR-AND-KMS-ALERT-COVERAGE-001",
                    Severity::High,
                    "verify/telemetry.rs check_baton_and_node_exporter must verify .prom mtime freshness via evaluate_prom_textfile_freshness",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_r70_security(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("verify/security.rs") || norm.contains("holdout_r70_security") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !fn_body.contains("check_retired_host_artifacts") {
                findings.push(make_finding(
                    "SRV-HOST-NO-RETIRED-OLLAMA-OR-SH-BIN-001",
                    Severity::High,
                    "verify/security.rs check_live_repo_parity must enforce check_retired_host_artifacts against retired ollama/cloudflared/sh wrappers",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_custody_secrets_and_ciphers") {
            if !fn_body.contains("audit_secret_dir_permissions") {
                findings.push(make_finding(
                    "SRV-ETC-SECRET-DIR-DAC-ENUM-001",
                    Severity::Critical,
                    "verify/security.rs check_custody_secrets_and_ciphers must dynamically enumerate /etc/freshcredit & /etc/shigaki-srv DAC via audit_secret_dir_permissions",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("verify/parity.rs") || norm.contains("holdout_r70_parity") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_retired_host_artifacts") {
            if !fn_body.contains("/usr/local/bin/ollama")
                || !fn_body.contains("/etc/systemd/system/cloudflared.service")
            {
                findings.push(make_finding(
                    "SRV-HOST-NO-RETIRED-OLLAMA-OR-SH-BIN-001",
                    Severity::High,
                    "verify/parity.rs check_retired_host_artifacts must forbid retired ollama binary/unit and bare-metal cloudflared.service",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_r70_psi(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("psi.rs") || norm.contains("holdout_r70_psi") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_psi_shedder") {
            if fn_body.contains("PSI_MEM_PATH") && fn_body.contains("into_raw_fd()") {
                findings.push(make_finding(
                    "SRV-PSI-FD-AND-FENCE-FLOCK-FAILCLOSED-001",
                    Severity::Critical,
                    "run_psi_shedder must retain /proc/pressure/memory FD via Arc<File> rather than leaked raw into_raw_fd()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "apply_k8s_write_fence") {
            if fn_body.contains("acquire_k8s_fence_lock") && !fn_body.contains("let Some(") {
                findings.push(make_finding(
                    "SRV-PSI-FD-AND-FENCE-FLOCK-FAILCLOSED-001",
                    Severity::Critical,
                    "apply_k8s_write_fence must fail closed via `let Some(_fence_lock) = acquire_k8s_fence_lock()`",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
