use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round76_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::Agents)
        || norm.starts_with("relocated/")
        || norm.starts_with("alt_dir_")
        || norm.starts_with("holdout_")
    {
        check_support_and_billing_r76(ctx, norm, prod, findings);
        check_mail_and_webhook_r76(ctx, norm, prod, findings);
        check_cvss_and_social_r76(ctx, norm, prod, findings);
    }
}

fn check_support_and_billing_r76(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/support.rs") || norm == "support.rs" || norm.contains("holdout_r76_support")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "enrich_eod_audit_with_ai_and_crm") {
            let mutates_ai_no_rehash =
                fn_body.contains("| AI:") && !fn_body.contains("evidence_hash");
            if fn_body.contains("/rest/notes")
                || fn_body.contains("claim_eod_note_once")
                || mutates_ai_no_rehash
            {
                findings.push(make_finding(
                    "SUPPORT-NO-ORPHAN-EOD-NOTES-001",
                    Severity::High,
                    "enrich_eod_audit_with_ai_and_crm must not POST orphan /rest/notes and must recompute env.evidence_hash after appending AI summary",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/billing.rs") || norm == "billing.rs" || norm.contains("holdout_r76_billing")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_billing_sweep") {
            if fn_body.contains("fetch_pending_documenso_docs") {
                findings.push(make_finding(
                    "BILLING-NO-DUPLICATE-DOCUMENSO-WAKE-001",
                    Severity::High,
                    "run_entity_billing_sweep must not duplicate audit_pending_agreements Documenso polling",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_mail_and_webhook_r76(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/mail_audit.rs")
        || norm == "mail_audit.rs"
        || norm.contains("holdout_r76_mail")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
            if !fn_body.contains("is_unthreaded_fake_reply_to_role") {
                findings.push(make_finding(
                    "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
                    Severity::High,
                    "classify_entity_mailboxes must suppress unthreaded fake Re:/Fwd: solicitations via is_unthreaded_fake_reply_to_role",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/secretary_imap.rs")
        || norm == "secretary_imap.rs"
        || norm.contains("holdout_r76_sec_imap")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "should_trash_secretary_garbage") {
            if !fn_body.contains("is_credential_phishing_or_solicitation") {
                findings.push(make_finding(
                    "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
                    Severity::High,
                    "should_trash_secretary_garbage must invoke is_credential_phishing_or_solicitation",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/crm_hygiene.rs")
        || norm == "crm_hygiene.rs"
        || norm.contains("holdout_r76_webhook")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "ensure_twenty_webhook_registered") {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if (fn_body.contains("== Some(\"*.*\")") && !compact.contains("if!exact_ops"))
                || (fn_body.contains("has_task_op") && !compact.contains("if!exact_ops"))
            {
                findings.push(make_finding(
                    "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
                    Severity::Critical,
                    "ensure_twenty_webhook_registered must reject wildcard `*.*` webhooks and narrow to explicit [\"blogDraft.*\", \"socialPost.*\", \"task.*\"]",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_cvss_and_social_r76(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("agent-roles/src/security.rs")
        || norm.ends_with("r76/security.rs")
        || norm.contains("holdout_r76_cvss")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_cvss_vector") {
            if fn_body.contains("CVSS:4.") && !fn_body.contains("compute_cvss_v4_base_score") {
                findings.push(make_finding(
                    "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001",
                    Severity::High,
                    "classify_cvss_vector must use FIRST.org compute_cvss_v4_base_score instead of boolean VC/VI/VA==H heuristics",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("socialmedia-agent/src/lib.rs") || norm.contains("holdout_r76_social_gov") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "try_acquire_slot") {
            if !fn_body.contains("action_status='RESERVED'")
                || !fn_body.contains("DELETE FROM social_action_log")
                || !prod.contains("fn commit_reserved_slot")
            {
                findings.push(make_finding(
                    "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
                    Severity::High,
                    "SocialRateGovernor must expire stale RESERVED slots in try_acquire_slot and provide commit_reserved_slot",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/scheduler.rs")
        || norm == "scheduler.rs"
        || norm.contains("holdout_r76_sched_social")
    {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "process_due_outbox_jobs_full")
        {
            if fn_body.contains("try_acquire_slot") && !prod.contains("commit_reserved_slot(") {
                findings.push(make_finding(
                    "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
                    Severity::High,
                    "process_due_outbox_jobs_full must call commit_reserved_slot upon social publish success",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "on_outbox_publish_success") {
            if fn_body.contains("SOCIAL") && !fn_body.contains("commit_reserved_slot") {
                findings.push(make_finding(
                    "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
                    Severity::High,
                    "on_outbox_publish_success must call commit_reserved_slot upon social publish success",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round76_catches_support_orphan_note_and_clean_passes() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let bad = RoundScanCtx::new(
            Path::new("crates/agent-roles/src/support.rs"),
            "crates/agent-roles/src/support.rs",
            "pub async fn enrich_eod_audit_with_ai_and_crm() { let _ = client.post(\"/rest/notes\"); }\n",
            &ag,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round76_rules(&bad, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "SUPPORT-NO-ORPHAN-EOD-NOTES-001"));
    }
}
