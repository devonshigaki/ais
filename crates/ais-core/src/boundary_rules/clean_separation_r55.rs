use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round55_rules(
    root: &Path,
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

    if ((norm.ends_with("/Dockerfile") && norm != "infra/Dockerfile.sovereign")
        || norm.contains("holdout_r55_dockerfile"))
        && content.contains("COPY crates")
        && (norm.contains("holdout_r55_dockerfile") || !root.join(".dockerignore").is_file())
    {
        findings.push(make_finding(
            "DOCKER-SUBDIR-DOCKERFILE-ROOT-IGNORE-002",
            Severity::High,
            format!("{norm} copies root workspace crates without a root .dockerignore"),
            file.to_path_buf(),
            1,
        ));
        return;
    }

    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r55_")
        || norm.starts_with("relocated/");
    if !is_srv {
        return;
    }

    if norm.ends_with("sovereign-meet-transcriber.service")
        || norm.contains("holdout_r55_transcriber.service")
    {
        if content.contains("freshcredit_crm_integrations")
            || (content.contains("MEET_RECORDINGS_DIR=")
                && !content.contains("MEET_RECORDINGS_DIR=/srv/meet-recordings/recordings"))
        {
            findings.push(make_finding(
                "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
                Severity::High,
                "sovereign-meet-transcriber.service must point MEET_RECORDINGS_DIR at /srv/meet-recordings/recordings and drop freshcredit_crm_integrations",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if (norm.ends_with("infra/meet/jibri/finalize.sh") || norm.contains("holdout_r55_finalize.sh"))
        && (!content.contains("g+rwX") || !content.contains(".ready"))
    {
        findings.push(make_finding(
            "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
            Severity::High,
            "Jibri finalize.sh must apply chmod -R g+rwX before touching .ready so non-root transcriber can rename/write inside session dirs",
            file.to_path_buf(),
            1,
        ));
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r55(file, &norm, &prod, findings);
}

fn check_rust_r55(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    check_r55_alerts(file, norm, prod, findings);
    check_r55_dr_and_sec(file, norm, prod, findings);
}

fn check_r55_alerts(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("ops/alerts.rs")
        || norm.contains("holdout_r55_alerts.rs")
        || norm.starts_with("relocated/"))
    {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "read_http_alert_request") {
        let delegates = fn_body.contains("read_http_alert_request_with_budget");
        if !delegates
            && (!fn_body.contains("408 Request Timeout")
                || !fn_body.contains("saturating_add(content_len)")
                || !fn_body.contains("400 Bad Request")
                || fn_body.contains("buf.len().min("))
        {
            findings.push(make_finding(
                "HTTP-ALERT-BRIDGE-COMPLETE-BODY-AND-JSON-400-001",
                Severity::Critical,
                "read_http_alert_request must enforce monotonic 408 timeout and reject truncated HTTP bodies with 400",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "read_http_alert_request_with_budget") {
        if !fn_body.contains("408 Request Timeout")
            || !fn_body.contains("saturating_add(content_len)")
            || !fn_body.contains("400 Bad Request")
            || fn_body.contains("buf.len().min(")
        {
            findings.push(make_finding(
                "HTTP-ALERT-BRIDGE-COMPLETE-BODY-AND-JSON-400-001",
                Severity::Critical,
                "read_http_alert_request_with_budget must enforce monotonic 408 timeout and reject truncated HTTP bodies with 400",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "handle_alert_conn") {
        if !fn_body.contains("parse_firing_critical_alerts_checked") {
            findings.push(make_finding(
                "HTTP-ALERT-BRIDGE-COMPLETE-BODY-AND-JSON-400-001",
                Severity::Critical,
                "handle_alert_conn must validate Alertmanager JSON via parse_firing_critical_alerts_checked (400 on malformed payload)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_r55_dr_and_sec(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    check_r55_dr_backup(file, norm, prod, findings);
    check_r55_dr_mod(file, norm, prod, findings);
    check_r55_security(file, norm, prod, findings);
}

fn check_r55_dr_backup(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("dr/backup.rs")
        || norm.contains("holdout_r55_backup.rs")
        || norm.starts_with("relocated/"))
    {
        return;
    }
    if prod.contains("freshcredit_crm_integrations") {
        findings.push(make_finding(
            "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
            Severity::High,
            "dr/backup.rs must not reference retired freshcredit_crm_integrations volume",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "backup_host_configs") {
        if !fn_body.contains("\"etc/shigaki-srv\"")
            || !fn_body.contains("\"etc/default/earlyoom\"")
            || !fn_body.contains("\"etc/logrotate.d/shigaki-sovereign\"")
        {
            findings.push(make_finding(
                "DR-COLD-CONFIG-TOTALITY-AND-USB-PROM-FRESH-001",
                Severity::High,
                "backup_host_configs must archive etc/shigaki-srv, etc/default/earlyoom, and etc/logrotate.d/shigaki-sovereign for cold recovery",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_r55_dr_mod(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("dr/mod.rs")
        || norm.contains("holdout_r55_dr_mod.rs")
        || norm.starts_with("relocated/"))
    {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "sync_sd_rpo_vault") {
        let calls_prom = fn_body.matches("export_usb_vault_prom()").count();
        if !fn_body.contains("syncfs_path") || calls_prom < 2 {
            findings.push(make_finding(
                "DR-COLD-CONFIG-TOTALITY-AND-USB-PROM-FRESH-001",
                Severity::High,
                "sync_sd_rpo_vault must refresh shigaki_usb_vault.prom after syncing (not only on early return)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "detach_usb_vault") {
        if fn_body.contains("fs::write(") || !fn_body.contains("atomic_write_file") {
            findings.push(make_finding(
                "DR-COLD-CONFIG-TOTALITY-AND-USB-PROM-FRESH-001",
                Severity::High,
                "detach_usb_vault must write USB_VAULT_ABSENT_MARKER via atomic_write_file",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_r55_security(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !(norm.ends_with("verify/security.rs")
        || norm.contains("holdout_r55_security.rs")
        || norm.starts_with("relocated/"))
    {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "check_docker_firewall_and_iface") {
        if !fn_body.contains("freshcredit_crm_integrations")
            || !fn_body.contains("/srv/meet-recordings/recordings")
        {
            findings.push(make_finding(
                "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
                Severity::High,
                "verify/security.rs must reject leftover freshcredit_crm_integrations and check /srv/meet-recordings/recordings group ACL",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
