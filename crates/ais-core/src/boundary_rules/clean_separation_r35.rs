use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round35_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs")
        || rel_str.contains("compliance/rules/")
        || rel_str.contains("autoresearch-harness/")
    {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r35_");
    if !is_agents {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_mail_and_keyring_r35(file, rel_str, &prod, findings);
    check_jitsi_webhook_and_bandit_r35(file, rel_str, &prod, findings);
}

fn check_mail_and_keyring_r35(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "send_entity_email_with_cap") {
        if fn_body.contains("replace(\"\\r\\n.\\r\\n\"")
            || !fn_body.contains("format_rfc5321_data_body")
        {
            findings.push(make_finding(
                "MAIL-RFC5321-DOTSTUFF-001",
                Severity::Critical,
                "send_entity_email_with_cap must normalize CRLF and dot-stuff every line via format_rfc5321_data_body",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "imap_cmd") {
        if (rel_str.ends_with("secretary_imap.rs") || rel_str.contains("holdout_r35_"))
            && (fn_body.contains("format!(\"imap {cmd}") || fn_body.contains("{cmd} failed"))
        {
            findings.push(make_finding(
                "MAIL-IMAP-NO-CRED-ECHO-001",
                Severity::Critical,
                "imap_cmd must never echo raw IMAP command strings (such as LOGIN credentials) in Err(...)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "from_env_for") {
        if (rel_str.ends_with("entity_cell_crypto.rs") || rel_str.contains("holdout_r35_"))
            && !fn_body.contains("ring.secret(slot).is_none()")
        {
            findings.push(make_finding(
                "KEYRING-ENTITY-PRECEDENCE-001",
                Severity::High,
                "SingleEntityKeyring::from_env_for must only apply global env fallbacks when ring.secret(slot).is_none()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_role_digests") {
        if !fn_body.contains("SecretaryScope::BoardAll")
            || !fn_body.contains("release_claimed_tasks")
        {
            findings.push(make_finding(
                "SECRETARY-DRAFT-COMPLETION-SCOPE-001",
                Severity::High,
                "dispatch_daily_role_digests must mark LEAD_OUTBOUND_SALES_DRAFT DONE only after BoardAll/Product delivery and release_claimed_tasks on failure",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_jitsi_webhook_and_bandit_r35(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "write_meet_booking_metadata") {
        if !fn_body.contains("create_new(true)") || !fn_body.contains("sync_all") {
            findings.push(make_finding(
                "MEET-JITSI-HOST-AND-MODE-001",
                Severity::High,
                "write_meet_booking_metadata must write PII atomically with create_new(true), 0o600, and sync_all()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "extract_jitsi_room_for_base_url") {
        if !fn_body.contains("Url::parse") || !fn_body.contains("expected_host") {
            findings.push(make_finding(
                "MEET-JITSI-HOST-AND-MODE-001",
                Severity::High,
                "extract_jitsi_room_for_base_url must validate URL host matches jitsi_base_url via url::Url::parse",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "execute_documenso_sync_job") {
        if fn_body.contains("@freshcredit.com") {
            findings.push(make_finding(
                "DOCUMENSO-ENTITY-DOMAIN-001",
                Severity::High,
                "execute_documenso_sync_job fallback email must use job.entity.canonical_mail_domain()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("agent-service/src/lib.rs") || rel_str.contains("holdout_r35_") {
        for fn_name in [
            "webhook_twenty_approval",
            "webhook_forms",
            "webhook_cal",
            "webhook_twilio_sms",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("tokio::spawn(") {
                    findings.push(make_finding(
                        "WEBHOOK-BG-SHUTDOWN-DRAIN-001",
                        Severity::High,
                        "Webhook background tasks must use st.spawn_tracked_bg(...) so shutdown drains all permits before WAL checkpoint",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "select_arm_thompson_with_propensity") {
        if !fn_body.contains("EPSILON_EXPLORE")
            && !fn_body.contains("select_arm_thompson_with_simplex")
        {
            findings.push(make_finding(
                "BANDIT-EPSILON-PROPENSITY-001",
                Severity::High,
                "select_arm_thompson_with_propensity must mix explicit EPSILON_EXPLORE matching the 0.05 propensity floor",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "select_arm_thompson_with_simplex") {
        if !fn_body.contains("EPSILON_EXPLORE") {
            findings.push(make_finding(
                "BANDIT-EPSILON-PROPENSITY-001",
                Severity::High,
                "select_arm_thompson_with_simplex must mix explicit EPSILON_EXPLORE matching the 0.05 propensity floor",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
