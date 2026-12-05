use super::super::make_finding;
use super::{extract_all_rust_fn_spans, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round19_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("dynamic-k8s.yml") {
        if let Some(pos) = content.find("sovereign-agent-https:") {
            let slice: String = content[pos..].chars().take(520).collect();
            if !slice.contains("/webhooks/cal/") {
                findings.push(make_finding(
                    "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
                    Severity::High,
                    "dynamic-k8s.yml sovereign-agent-https missing /webhooks/cal/",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if pallets.contains(&PalletKind::FreshCredit)
        && (rel_str == "Cargo.toml" || rel_str.ends_with("/Cargo.toml"))
        && content.contains("FreshCredit/fresh-protocol")
        && content.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#')
                && t.contains("FreshCredit/fresh-protocol")
                && t.contains("branch =")
        })
    {
        findings.push(make_finding(
            "FOUNDATION-GIT-REV-FRESHNESS-003",
            Severity::High,
            "freshcredit Cargo.toml must pin immutable tag/rev for FreshCredit/fresh-protocol",
            file.to_path_buf(),
            1,
        ));
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_mail_bulk_spam_and_defang(&prod, file, findings);
    check_crm_metadata_self_heal(&prod, file, findings);
    check_cal_webhook_and_cancel_revoke(&prod, file, findings);
    check_website_deploy_cgroup(&prod, file, findings);

    fn check_mail_bulk_spam_and_defang(prod: &str, file: &Path, findings: &mut Vec<Finding>) {
        if prod.contains("BODY.PEEK[HEADER.FIELDS")
            && (!prod.contains("LIST-UNSUBSCRIBE")
                || !prod.contains("PRECEDENCE")
                || !prod.contains("X-SPAM"))
        {
            findings.push(make_finding(
                "MAIL-BULK-SPAM-DEMOTE-AND-DEFANG-001",
                Severity::High,
                "IMAP HEADER.FIELDS fetch must request LIST-UNSUBSCRIBE, PRECEDENCE, and X-SPAM",
                file.to_path_buf(),
                1,
            ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
            if !fn_body.contains("list_unsub")
                || !fn_body.contains("precedence")
                || !fn_body.contains("x_spam")
            {
                findings.push(make_finding(
                "MAIL-BULK-SPAM-DEMOTE-AND-DEFANG-001",
                Severity::High,
                "is_automated_sender_or_header must demote List-Unsubscribe, Precedence, and X-Spam",
                file.to_path_buf(),
                1,
            ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_eod_email_audit") {
            if fn_body.contains("/rest/notes")
                && (!fn_body.contains("defang_email_for_crm") || !fn_body.contains("evidence_hash"))
            {
                findings.push(make_finding(
                "MAIL-BULK-SPAM-DEMOTE-AND-DEFANG-001",
                Severity::High,
                "run_entity_eod_email_audit CRM notes must defang emails and deduplicate by hash",
                file.to_path_buf(),
                1,
            ));
            }
        }
    }

    fn check_crm_metadata_self_heal(prod: &str, file: &Path, findings: &mut Vec<Finding>) {
        if prod.contains("fn verify_twenty_content_schema(")
            && !prod.contains("fn ensure_twenty_content_schema(")
        {
            findings.push(make_finding(
            "CRM-METADATA-SELF-HEAL-001",
            Severity::Medium,
            "crm_hygiene must pair verify_twenty_content_schema with ensure_twenty_content_schema",
            file.to_path_buf(),
            1,
        ));
        }
    }

    fn check_cal_webhook_and_cancel_revoke(prod: &str, file: &Path, findings: &mut Vec<Finding>) {
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_cal_webhook") {
            if !fn_body.contains("constant_time_compare_secrets")
                || !fn_body.contains("no-secret-provided")
                || !fn_body.contains("claim_immutable_nonce")
            {
                findings.push(make_finding(
                "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
                Severity::Critical,
                "verify_cal_webhook must reject 'no-secret-provided', compare constant-time, and claim nonce",
                file.to_path_buf(),
                1,
            ));
            }
        }
        if (prod.contains(".route(") || prod.contains("Router::new()"))
            && prod.contains("\"/webhooks/twenty/")
            && !prod.contains("\"/webhooks/cal/")
        {
            findings.push(make_finding(
            "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
            Severity::High,
            "agent-service router exposing /webhooks/twenty/ must also register /webhooks/cal/:entity",
            file.to_path_buf(),
            1,
        ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "revoke_cal_booking_flow_event") {
            if !fn_body.contains("attributed_cal_bookings") {
                findings.push(make_finding(
                "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
                Severity::High,
                "revoke_cal_booking_flow_event must revoke matching attributed_cal_bookings row",
                file.to_path_buf(),
                1,
            ));
            }
        }
    }

    fn check_website_deploy_cgroup(prod: &str, file: &Path, findings: &mut Vec<Finding>) {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_website_deploy") {
            if !fn_body.contains("systemd-run")
                || !fn_body.contains("MemorySwapMax=0")
                || !fn_body.contains("GIT_COMMIT_SHA")
            {
                findings.push(make_finding(
                "SRV-WEBSITE-DEPLOY-CGROUP-001",
                Severity::High,
                "run_website_deploy must run under systemd-run with MemorySwapMax=0 and GIT_COMMIT_SHA",
                file.to_path_buf(),
                1,
            ));
            }
        }
    }
}
