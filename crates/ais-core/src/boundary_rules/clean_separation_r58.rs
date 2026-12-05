use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round58_rules(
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
        check_k8s_yaml_r58(file, content, findings);
        return;
    }

    if !norm.ends_with(".rs") && content.contains("vault_audit.log") && content.contains('{') {
        check_vault_logrotate_r58(file, content, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r58(file, &prod, findings);
}

fn check_k8s_yaml_r58(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for doc in content.split("\n---") {
        for line in doc.lines() {
            let t = line.trim();
            if t.contains("archive_command=")
                && (t.contains("cp -n")
                    || t.contains("--no-clobber")
                    || !t.contains("conv=fsync")
                    || !t.contains(".tmp")
                    || !t.contains("mv -f"))
            {
                findings.push(make_finding(
                    "PG-ARCHIVE-CMD-ATOMIC-FSYNC-NO-CP-N-001",
                    Severity::Critical,
                    "PostgreSQL archive_command must use atomic .tmp + conv=fsync + mv -f (never cp -n)",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        let is_pod_workload = doc.contains("kind: Deployment") || doc.contains("kind: StatefulSet");
        if !is_pod_workload {
            continue;
        }
        let has_redis = doc.contains("image: redis@sha256:") || doc.contains("image: redis:");
        if has_redis && !doc.contains("mountPath: /data") {
            findings.push(make_finding(
                "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
                Severity::High,
                "Redis container under Docker CRI must mount explicit PVC or emptyDir at /data",
                file.to_path_buf(),
                1,
            ));
            return;
        }
        let has_vault_server = doc.contains("image: hashicorp/vault")
            && doc.contains("vault")
            && doc.contains("server");
        if has_vault_server && !doc.contains("mountPath: /vault/logs") {
            findings.push(make_finding(
                "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
                Severity::High,
                "Vault container under Docker CRI must mount explicit emptyDir at /vault/logs",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_vault_logrotate_r58(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let has_copytruncate = content.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#') && t == "copytruncate"
    });
    let has_root_create = content.contains("create 0600 root");
    let has_sighup =
        content.contains("postrotate") && (content.contains("-HUP") || content.contains("SIGHUP"));
    if has_copytruncate || has_root_create || !content.contains("create 0600 ") || !has_sighup {
        findings.push(make_finding(
            "VAULT-LOGROTATE-SIGHUP-NONROOT-DAC-001",
            Severity::High,
            "Vault audit logrotate must use non-root create 0600 ownership + postrotate SIGHUP (never copytruncate or root create)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r58(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "export_standby_sqlite") {
        if !fn_body.contains("validate_sqld_dump_complete") {
            findings.push(make_finding(
                "SRV-PROMOTER-DUMP-AND-PG-HEALTH-001",
                Severity::Critical,
                "export_standby_sqlite must validate trailing COMMIT; via validate_sqld_dump_complete",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "export_pg_health_prom") {
        if !fn_body.contains(".postgres") || fn_body.contains("\"deploy/satellite-postgres\"") {
            findings.push(make_finding(
                "SRV-PROMOTER-DUMP-AND-PG-HEALTH-001",
                Severity::High,
                "export_pg_health_prom must iterate all PostgreSQL clusters (wcfg.postgres) rather than querying only satellite-postgres",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "check_docker_firewall_and_iface") {
        if !fn_body.contains("check_docker_volume_custody") {
            findings.push(make_finding(
                "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
                Severity::High,
                "check_docker_firewall_and_iface must enforce zero anonymous/orphan Docker volumes via check_docker_volume_custody",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "check_docker_volume_custody") {
        let delegates = fn_body.contains("evaluate_docker_volume_custody");
        if !delegates
            && (!fn_body.contains("find_anonymous_docker_volume_mounts")
                || !fn_body.contains("find_orphan_docker_volume_dirs"))
        {
            findings.push(make_finding(
                "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
                Severity::High,
                "check_docker_volume_custody must check both anonymous Type=volume mounts and unreferenced volume directories",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_docker_volume_custody") {
        if !fn_body.contains("find_anonymous_docker_volume_mounts")
            || !fn_body.contains("find_orphan_docker_volume_dirs")
        {
            findings.push(make_finding(
                "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
                Severity::High,
                "evaluate_docker_volume_custody must check both anonymous Type=volume mounts and unreferenced volume directories",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
