use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round42_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.contains("compliance/rules/")
        || norm_rel.contains("xtask/src/compliance/")
        || norm_rel.contains("autoresearch-harness/")
        || norm_rel.contains("boundary_rules/")
        || norm_rel.contains("doctor/")
    {
        return;
    }

    check_mail_garbage_trash_sieve_r42(file, &norm_rel, content, pallets, findings);

    if !norm_rel.ends_with(".rs") {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r42_");
    if !is_agents {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_apollo_and_lead_vetting_r42(file, &norm_rel, &prod, findings);
    check_analytics_and_bandit_purity_r42(file, &norm_rel, &prod, findings);
}

fn check_apollo_and_lead_vetting_r42(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crm_hygiene.rs") || rel_str.contains("holdout_r42_apollo") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_lead_cursor_and_outbound_sweep") {
            let discards_apollo = fn_body.contains("\"crm.apollo_enrich\"")
                && !fn_body.contains("resolve_apollo_firmographics");
            if discards_apollo
                || !fn_body.contains("resolve_apollo_firmographics")
                || !fn_body.contains("crm.company_patch_domain")
            {
                findings.push(make_finding(
                    "APOLLO-ENRICH-WRITEBACK-001",
                    Severity::Critical,
                    "run_lead_cursor_and_outbound_sweep must cache Apollo results via resolve_apollo_firmographics and write domains back via crm.company_patch_domain",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "finish_lead_outbound_sweep") {
            if fn_body.contains("claim_pending_tasks(")
                || !fn_body.contains("claim_pending_tasks_by_kind")
                || !fn_body.contains("vet_inbound_lead_deterministically")
            {
                findings.push(make_finding(
                    "APOLLO-ENRICH-WRITEBACK-001",
                    Severity::Critical,
                    "finish_lead_outbound_sweep must claim SUPPORT_SALES_HANDOFF via claim_pending_tasks_by_kind and vet spam via vet_inbound_lead_deterministically",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("agent-service/src/lib.rs") || rel_str.contains("holdout_r42_forms") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_forms") {
            if !fn_body.contains("vet_inbound_lead_deterministically") {
                findings.push(make_finding(
                    "APOLLO-ENRICH-WRITEBACK-001",
                    Severity::Critical,
                    "webhook_forms must run vet_inbound_lead_deterministically before waking Sablier or creating CRM records",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_analytics_and_bandit_purity_r42(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crm_analytics.rs") || rel_str.contains("holdout_r42_analytics") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_posthog_hogql_for_project") {
            if !fn_body.contains("normalize_posthog_query_base")
                || !fn_body.contains("is_readonly_hogql")
            {
                findings.push(make_finding(
                    "LEAD-ANALYTICS-CLOSED-LOOP-001",
                    Severity::High,
                    "fetch_posthog_hogql_for_project must normalize *.i.posthog.com hosts and enforce is_readonly_hogql",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crm_hygiene.rs") || rel_str.contains("holdout_r42_analytics") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "content_object_specs") {
            if !fn_body.contains("\"impressions\"") || !fn_body.contains("\"engagementCount\"") {
                findings.push(make_finding(
                    "LEAD-ANALYTICS-CLOSED-LOOP-001",
                    Severity::High,
                    "Twenty CRM socialPost schema must declare impressions and engagementCount fields",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "finish_lead_outbound_sweep") {
            if !fn_body.contains("poll_posthog_funnel_6h")
                || !fn_body.contains("poll_social_analytics_6h")
            {
                findings.push(make_finding(
                    "LEAD-ANALYTICS-CLOSED-LOOP-001",
                    Severity::High,
                    "finish_lead_outbound_sweep must evaluate 6h-gated PostHog funnel and multi-platform social engagement telemetry",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crm_hygiene.rs") || rel_str.contains("holdout_r42_bandit") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "poll_social_analytics_6h") {
            if fn_body.contains("bandit_decisions")
                || fn_body.contains("apply_bandit_trial_fraction")
                || fn_body.contains("outcome_credit")
            {
                findings.push(make_finding(
                    "BANDIT-CAUSAL-REWARD-PURITY-001",
                    Severity::High,
                    "poll_social_analytics_6h must never feed vanity social engagement into bandit_decisions rewards (Goodhart contamination)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("entity_cell.rs") || rel_str.contains("holdout_r42_bandit") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "prune_stale_rows") {
            if !fn_body.contains("prune_stale_cell_tables") {
                findings.push(make_finding(
                    "BANDIT-CAUSAL-REWARD-PURITY-001",
                    Severity::High,
                    "EntityCell::prune_stale_rows must prune crm_apollo_cache and social_post_metrics via prune_stale_cell_tables",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_mail_garbage_trash_sieve_r42(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("infra/mail/rspamd/local.d/milter_headers.conf")
        || rel_str.contains("holdout_r42_milter"))
        && (!content.contains("spam-header")
            || !content.contains("x-spam-status")
            || !content.contains("remove_upstream_spam_flag = true"))
    {
        findings.push(make_finding(
            "MAIL-GARBAGE-TRASH-SIEVE-001",
            Severity::Critical,
            "Rspamd milter_headers.conf must enable x-spam-status, remove_upstream_spam_flag = true, and spam-header -> X-Spam: Yes",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("infra/mail/sieve/10-garbage-to-trash.sieve")
        || rel_str.contains("holdout_r42_sieve"))
        && (!content.contains("KNOWN_GOOD_SENDER_DOMAIN")
            || !content.contains("REPLY")
            || !content.contains("fileinto :create \"Trash\""))
    {
        findings.push(make_finding(
            "MAIL-GARBAGE-TRASH-SIEVE-001",
            Severity::Critical,
            "10-garbage-to-trash.sieve must exempt KNOWN_GOOD_SENDER_DOMAIN/REPLY and route spam verdicts to Trash",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/mail/user-patches.sh") || rel_str.contains("holdout_r42_patches") {
        let grants_write_acl = content.lines().any(|l| {
            l.contains("user=audit-")
                && l.split_whitespace().last().is_some_and(|perm| perm != "lr")
        });
        let missing_sieve_in_full_patch = (content.contains("rspamd/local.d")
            || content.contains("sieve-global")
            || rel_str.contains("holdout_r42_patches"))
            && !content.contains("10-garbage-to-trash.sieve");
        if grants_write_acl || missing_sieve_in_full_patch {
            findings.push(make_finding(
                "MAIL-GARBAGE-TRASH-SIEVE-001",
                Severity::Critical,
                "user-patches.sh must compile 10-garbage-to-trash.sieve and keep Dovecot audit-* master ACLs strictly lr",
                file.to_path_buf(),
                1,
            ));
        }
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r42_");
    if is_agents
        && (rel_str.ends_with("secretary_imap.rs") || rel_str.contains("holdout_r42_sec_imap"))
    {
        let prod = strip_rust_line_comments_quote_aware(content);
        for fn_body in extract_all_rust_fn_spans(&prod, None, "poll_secretary_inbox_once") {
            if !fn_body.contains("should_trash_secretary_garbage")
                || !fn_body.contains("is_authorized_secretary_sender")
            {
                findings.push(make_finding(
                    "MAIL-GARBAGE-TRASH-SIEVE-001",
                    Severity::Critical,
                    "poll_secretary_inbox_once must trash unauthorized spam via should_trash_secretary_garbage while protecting is_authorized_secretary_sender",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(&prod, None, "should_trash_secretary_garbage") {
            if !fn_body.contains("if is_authorized_team") {
                findings.push(make_finding(
                    "MAIL-GARBAGE-TRASH-SIEVE-001",
                    Severity::Critical,
                    "should_trash_secretary_garbage must return false for authorized TeamRoster senders",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round42_catches_apollo_enrich_discard() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let mut findings = Vec::new();
        check_round42_rules(
            Path::new("crates/agent-roles/src/crm_hygiene.rs"),
            "crates/agent-roles/src/crm_hygiene.rs",
            "pub async fn run_lead_cursor_and_outbound_sweep() { let _ = mcp.call_tool(Lead, \"crm.apollo_enrich\", &a).await; }\n",
            &pallets,
            &mut findings,
        );
        assert!(findings
            .iter()
            .any(|f| f.rule_code == "APOLLO-ENRICH-WRITEBACK-001"));
    }
}
