use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round59_rules(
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
    if !is_srv || !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_vault_proc_and_http_r59(file, &prod, findings);
    check_ups_and_verify_r59(file, &prod, findings);
}

fn check_vault_proc_and_http_r59(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "find_process_pid_by_comm_and_arg",
        "open_verified_pod_netns",
        "open_verified_pod_netns_spec",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let scans_proc = fn_body.contains("\"/proc\"") || fn_body.contains("\"comm\"");
            if scans_proc
                && (!fn_body.contains("expected_pod_mount_spec")
                    || !fn_body.contains("verify_pod_proc_attestation"))
            {
                findings.push(make_finding(
                    "VAULT-NETNS-PROC-MOUNTINFO-ATTEST-001",
                    Severity::Critical,
                    "pod netns discovery must attest kubepods cgroup + mountinfo via expected_pod_mount_spec and verify_pod_proc_attestation (CWE-290)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_pod_proc_attestation") {
        if !fn_body.contains("kubepods.slice/") || !fn_body.contains("/volumes/") {
            findings.push(make_finding(
                "VAULT-NETNS-PROC-MOUNTINFO-ATTEST-001",
                Severity::Critical,
                "verify_pod_proc_attestation must verify both kubepods.slice/ cgroup and /volumes/ mountinfo root",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "http_exchange_on_addr") {
        if !fn_body.contains("saturating_duration_since")
            || fn_body.contains("let _ = stream.set_read_timeout")
            || fn_body.contains("let _ = stream.set_write_timeout")
        {
            findings.push(make_finding(
                "HTTP-NETNS-MONOTONIC-DEADLINE-001",
                Severity::High,
                "http_exchange_on_addr must enforce a monotonic Instant deadline and check socket timeout Results",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "http_request_in_pod_netns") {
        if !fn_body.contains("http_exchange_on_addr")
            && !fn_body.contains("saturating_duration_since")
        {
            findings.push(make_finding(
                "HTTP-NETNS-MONOTONIC-DEADLINE-001",
                Severity::High,
                "http_request_in_pod_netns must delegate to deadline-bounded http_exchange_on_addr",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_ups_and_verify_r59(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_ups_notify") {
        if fn_body.contains("lowbatt_halt")
            && (fn_body.contains("deploy/satellite-postgres")
                || !fn_body.contains("checkpoint_all_postgres_clusters_bounded"))
        {
            findings.push(make_finding(
                "SRV-UPS-LOWBATT-ALL-PG-CHECKPOINT-001",
                Severity::High,
                "run_ups_notify lowbatt_halt must invoke checkpoint_all_postgres_clusters_bounded across all 5 PostgreSQL clusters",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "checkpoint_all_postgres_clusters_bounded")
    {
        if !fn_body.contains(".postgres") || !fn_body.contains("CHECKPOINT;") {
            findings.push(make_finding(
                "SRV-UPS-LOWBATT-ALL-PG-CHECKPOINT-001",
                Severity::High,
                "checkpoint_all_postgres_clusters_bounded must iterate all configured .postgres clusters and run CHECKPOINT;",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "check_dr_status_and_mirrors") {
        if !fn_body.contains("check_entity_wal_archives_and_timers") {
            findings.push(make_finding(
                "SRV-VERIFY-ENTITY-WAL-AND-ROTATE-TIMER-001",
                Severity::High,
                "check_dr_status_and_mirrors must verify entity WAL lag and new rotate/integrity timers via check_entity_wal_archives_and_timers",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "check_entity_wal_archives_and_timers") {
        if !fn_body.contains("shigaki-vault-audit-rotate")
            || !fn_body.contains("ENTITY_PG_WAL_ARCHIVES")
            || !fn_body.contains("check_wal_dir_lag")
        {
            findings.push(make_finding(
                "SRV-VERIFY-ENTITY-WAL-AND-ROTATE-TIMER-001",
                Severity::High,
                "check_entity_wal_archives_and_timers must audit shigaki-vault-audit-rotate and ENTITY_PG_WAL_ARCHIVES lag",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
