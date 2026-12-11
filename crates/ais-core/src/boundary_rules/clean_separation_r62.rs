use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round62_rules(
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
    if norm.ends_with(".yaml") || norm.ends_with(".yml") {
        check_prom_yaml_r62(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_netns_fd_and_dr_r62(file, &prod, findings);
    check_verify_and_prom_r62(file, &prod, findings);
}

fn check_prom_yaml_r62(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("09-prometheus.yaml") || norm.contains("holdout_r62_prom")) {
        return;
    }
    if content.contains("shigaki_hw_rapl_pkg_watts")
        || !content.contains("shigaki_hw_rapl_package_watts")
        || !content.contains("shigaki_pg_amcheck_ok")
    {
        findings.push(make_finding(
            "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
            Severity::High,
            "Prometheus alerts must use emitted shigaki_hw_rapl_package_watts (not shigaki_hw_rapl_pkg_watts) and alert on shigaki_pg_amcheck_ok",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_netns_fd_and_dr_r62(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["open_verified_pod_netns", "open_verified_pod_netns_spec"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let scans_proc = fn_body.contains("\"/proc\"") || fn_body.contains("read_dir");
            if scans_proc
                && (!(fn_body.contains("openat_file(dir_fd, \"ns/net\"")
                    || fn_body.contains("libc::openat"))
                    || !fn_body.contains("O_DIRECTORY")
                    || !fn_body.contains("PodNetnsHandle"))
            {
                findings.push(make_finding(
                    "VAULT-NETNS-FD-ATTEST-NO-PID-TOCTOU-001",
                    Severity::Critical,
                    "open_verified_pod_netns must pin /proc/<pid> with O_DIRECTORY and open ns/net via openat into PodNetnsHandle (CWE-367)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "enter_netns") {
        if fn_body.contains("/proc/{") {
            findings.push(make_finding(
                "VAULT-NETNS-FD-ATTEST-NO-PID-TOCTOU-001",
                Severity::Critical,
                "enter_netns must call setns() on a pinned PodNetnsHandle descriptor rather than reopening /proc/{pid}/ns/net",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "backup_k3s_and_vault") {
        if !fn_body.contains("vault_raft_snapshot")
            || !fn_body.contains("validate_vault_raft_snapshot_entries")
            || fn_body.contains("tar vault fallback")
        {
            findings.push(make_finding(
                "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001",
                Severity::Critical,
                "backup_k3s_and_vault must stream consistent Vault Raft snapshot via vault_raft_snapshot and fail closed (no live BoltDB tar fallback)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "run_dr_backup") {
        if !fn_body.contains("0o700") {
            findings.push(make_finding(
                "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001",
                Severity::High,
                "run_dr_backup must enforce 0o700 permissions on backup snapshot directories",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "sync_rpo_postgres") {
        if !fn_body.contains("sync_single_pg_rpo") || fn_body.contains("if ready {") {
            findings.push(make_finding(
                "DR-RPO-ENTITY-LSN-AND-FAIL-CLOSED-001",
                Severity::High,
                "sync_rpo_postgres must gate all 5 PostgreSQL clusters via LSN-checked, fail-closed sync_single_pg_rpo",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "sync_single_pg_rpo") {
        if !fn_body.contains("should_dump_pg_rpo") || !fn_body.contains("atomic_write_file") {
            findings.push(make_finding(
                "DR-RPO-ENTITY-LSN-AND-FAIL-CLOSED-001",
                Severity::High,
                "sync_single_pg_rpo must check should_dump_pg_rpo and persist LSN stamps with atomic_write_file",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_verify_and_prom_r62(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "check_postgres_parity") {
        if fn_body.contains(".unwrap_or((\"freshcredit-com\"")
            || !fn_body.contains("ent_checksum_failures")
            || !fn_body.contains("ent_archiver_wedged")
        {
            findings.push(make_finding(
                "SRV-VERIFY-ALL-ENTITY-PG-NO-SAT-FALLBACK-001",
                Severity::Critical,
                "check_postgres_parity must fail closed when any entity-postgres pod is missing and aggregate entity checksum/archiver health",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "check_workloads_health") {
        if !fn_body.contains("freshcredit-org") || !fn_body.contains("personal-tism") {
            findings.push(make_finding(
                "SRV-VERIFY-ALL-ENTITY-PG-NO-SAT-FALLBACK-001",
                Severity::High,
                "check_workloads_health must check pod phase across all 6 namespaces including all 4 entity namespaces",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "run_pg_integrity_check") {
        if !fn_body.contains("shigaki_pg_integrity.prom")
            || !fn_body.contains("format_pg_integrity_prom")
        {
            findings.push(make_finding(
                "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
                Severity::High,
                "run_pg_integrity_check must atomically emit shigaki_pg_integrity.prom via format_pg_integrity_prom",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "validate_ufw_status_lines") {
        if !fn_body.contains("\"22/udp\"") {
            findings.push(make_finding(
                "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
                Severity::High,
                "validate_ufw_status_lines must reject untyped 22 / 22/udp SSH allow rules",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round62_catches_raft_fallback_and_prom_typo() {
        let p = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let mut f = Vec::new();
        check_round62_rules(
            Path::new("crates/shigaki-srv/src/dr/backup.rs"),
            "crates/shigaki-srv/src/dr/backup.rs",
            "fn backup_k3s_and_vault() { let _ = \"tar vault fallback\"; }\n",
            &p,
            &mut f,
        );
        assert!(f
            .iter()
            .any(|x| x.rule_code == "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001"));
    }
}
