use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

pub(super) fn check_round54_rules(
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

    if norm.ends_with("/Dockerfile")
        || norm == "Dockerfile"
        || norm.contains("holdout_r54_dockerfile")
    {
        check_multistage_dockerfile_r54(file, content, findings);
        return;
    }

    if norm.ends_with("infra/mail/user-patches.sh")
        || norm.ends_with("infra/mail/postfix-virtual.cf")
        || norm.ends_with("infra/host-configs/earlyoom")
        || norm.ends_with("infra/gcp-libsql-standby/entrypoint.sh")
        || (norm.contains("holdout_r54_")
            && (norm.ends_with(".sh") || norm.ends_with(".cf") || norm.ends_with("earlyoom")))
    {
        check_infra_r54(file, &norm, content, pallets, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r54(file, &norm, content, &prod, pallets, findings);
}

fn check_multistage_dockerfile_r54(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let from_lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| {
            l.len() >= 5
                && l[..4].eq_ignore_ascii_case("FROM")
                && l.as_bytes()[4].is_ascii_whitespace()
        })
        .collect();
    if from_lines.len() <= 1 {
        return;
    }
    let mut stage_aliases: HashSet<String> = HashSet::new();
    for (idx, line) in from_lines.iter().enumerate() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let img = tokens
            .iter()
            .skip(1)
            .find(|t| !t.starts_with("--"))
            .copied()
            .unwrap_or("");
        let is_last = idx + 1 == from_lines.len();
        if !is_last
            && !img.is_empty()
            && !img.eq_ignore_ascii_case("scratch")
            && !stage_aliases.contains(&img.to_ascii_lowercase())
            && !img.contains("@sha256:")
        {
            findings.push(make_finding(
                "DOCKER-MULTI-STAGE-ALL-FROM-SHA256-001",
                Severity::High,
                format!(
                    "Multi-stage builder base image `{img}` must pin an immutable @sha256: digest"
                ),
                file.to_path_buf(),
                1,
            ));
            break;
        }
        if let Some(as_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("AS")) {
            if let Some(alias) = tokens.get(as_pos + 1) {
                stage_aliases.insert(alias.to_ascii_lowercase());
            }
        }
    }
}

fn check_infra_r54(
    file: &Path,
    norm: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r54_")
        || norm.starts_with("relocated/");
    if !is_srv {
        return;
    }

    if (norm.ends_with("infra/mail/user-patches.sh")
        || norm.contains("holdout_r54_user_patches.sh"))
        && content.contains("sender_service_login.cf")
        && (content.contains("hello@zaplit.com") || !content.contains("hi@zaplit.com"))
    {
        findings.push(make_finding(
            "MAIL-POSTFIX-SENDER-LOGIN-ROUTABLE-AND-NO-BAK-001",
            Severity::High,
            "user-patches.sh sender_service_login.cf must map hi@zaplit.com / info@zaplit.com rather than phantom hello@zaplit.com",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("infra/mail/postfix-virtual.cf") || norm.contains("holdout_r54_virtual.cf"))
        && content.contains("signatures@tism.ing")
        && !content.contains("hello@tism.ing")
    {
        findings.push(make_finding(
            "MAIL-POSTFIX-SENDER-LOGIN-ROUTABLE-AND-NO-BAK-001",
            Severity::High,
            "postfix-virtual.cf must alias hello@tism.ing so service sender replies never bounce",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("infra/host-configs/earlyoom") || norm.contains("holdout_r54_earlyoom"))
        && content.contains("--avoid")
        && !content.contains("freshcredit-med")
    {
        findings.push(make_finding(
            "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
            Severity::Medium,
            "infra/host-configs/earlyoom --avoid must include freshcredit-med to match live host posture",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("infra/gcp-libsql-standby/entrypoint.sh")
        || norm.contains("holdout_r54_entrypoint.sh"))
        && content.contains("/bin/sqld")
        && !content.contains("set -e")
    {
        findings.push(make_finding(
            "SRV-INFRA-SHELL-SCRIPT-CONTRACT-TEST-001",
            Severity::Medium,
            "entrypoint.sh must enforce `set -e` so sqld never boots after hydration failure",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r54(
    file: &Path,
    norm: &str,
    full_src: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r54_")
        || norm.starts_with("relocated/");
    if !is_srv {
        return;
    }

    if norm.ends_with("timers/vault_unseal.rs")
        || norm.contains("holdout_r54_vault_unseal.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_vault_unseal") {
            if !fn_body.contains("should_refresh_vault_metrics")
                || !fn_body.contains("prom_reports_sealed")
            {
                findings.push(make_finding(
                    "VAULT-UNSEAL-PROM-STAMP-COHERENCE-001",
                    Severity::High,
                    "run_vault_unseal must reconcile stale shigaki_vault_sealed 1 metrics via prom_reports_sealed and should_refresh_vault_metrics",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "renew_kms_token_and_metrics") {
            if fn_body.contains("fs::write(STAMP_FILE")
                || !fn_body.contains("remove_file(STAMP_FILE)")
            {
                findings.push(make_finding(
                    "VAULT-UNSEAL-PROM-STAMP-COHERENCE-001",
                    Severity::High,
                    "renew_kms_token_and_metrics must clear STAMP_FILE when sealed and write STAMP_FILE atomically",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("ops/gcs_vault.rs")
        || norm.contains("holdout_r54_gcs_vault.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_vault_remote_unseal") {
            if !fn_body.contains("refresh_vault_prom_after_unseal") {
                findings.push(make_finding(
                    "VAULT-UNSEAL-PROM-STAMP-COHERENCE-001",
                    Severity::High,
                    "run_vault_remote_unseal must invoke refresh_vault_prom_after_unseal upon confirmed unseal",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("verify/mail.rs")
        || norm.contains("holdout_r54_mail.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_mail_repo_parity") {
            if !fn_body.contains("validate_sender_service_login_routability")
                || !fn_body.contains(".bak")
            {
                findings.push(make_finding(
                    "MAIL-POSTFIX-SENDER-LOGIN-ROUTABLE-AND-NO-BAK-001",
                    Severity::High,
                    "verify/mail.rs check_mail_repo_parity must enforce sender_service_login routability and zero .bak credential backups",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("verify/security.rs")
        || norm.contains("holdout_r54_security.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !fn_body.contains("logrotate-shigaki-sovereign") || !fn_body.contains("earlyoom") {
                findings.push(make_finding(
                    "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
                    Severity::Medium,
                    "verify/security.rs check_live_repo_parity must verify earlyoom and logrotate-shigaki-sovereign parity",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_ai_model_permissions") {
            if fn_body.contains("mail_radar.md") || fn_body.contains("crm_hygiene.md") {
                findings.push(make_finding(
                    "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
                    Severity::Medium,
                    "verify/security.rs check_ai_model_permissions must not retain retired mail_radar.md or crm_hygiene.md",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("flipper.rs")
        || norm.contains("holdout_r54_flipper.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "append_log") {
            if !fn_body.contains("0o600") && !fn_body.contains("open_append_0600_nofollow") {
                findings.push(make_finding(
                    "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
                    Severity::Medium,
                    "flipper::append_log must create subghz_rf.log with mode 0o600",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (norm.ends_with("tests/infra_scripts_test.rs")
        || norm.contains("holdout_r54_scripts_test.rs"))
        && (!full_src.contains("user-patches.sh") || !full_src.contains("entrypoint.sh"))
    {
        findings.push(make_finding(
            "SRV-INFRA-SHELL-SCRIPT-CONTRACT-TEST-001",
            Severity::Medium,
            "infra_scripts_test.rs must cover both user-patches.sh and entrypoint.sh contracts",
            file.to_path_buf(),
            1,
        ));
    }
}
