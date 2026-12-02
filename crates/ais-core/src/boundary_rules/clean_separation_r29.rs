use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round29_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
        || rel_str.contains("crates/ais-")
    {
        return;
    }
    let norm_rel = rel_str.replace('\\', "/");
    if (norm_rel.ends_with(".rs") || norm_rel.ends_with(".ts") || norm_rel.ends_with(".py"))
        && content.contains("search.patentsview.org")
    {
        findings.push(make_finding(
                "USPTO-ODP-ENDPOINT-LIVE-001",
                Severity::High,
            "Legacy search.patentsview.org is offline; use api.uspto.gov/api/v1/patent/applications/search",
            file.to_path_buf(),
            1,
        ));
    }
    if !norm_rel.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_entity_cell_isolation(file, &norm_rel, &prod, findings);
    check_support_lead_inbound_outbound(file, &norm_rel, &prod, findings);
    check_secretary_sole_human_tunnel(file, &norm_rel, &prod, findings);
    check_secretary_email_and_twilio_auth(file, &prod, findings);
    check_crm_domain_veto_and_kv_prefix(file, &prod, findings);
}

fn check_entity_cell_isolation(file: &Path, rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_isolated_cell_mod = rel.ends_with("entity_cell.rs")
        || rel.ends_with("entity_cell_crypto.rs")
        || rel.contains("agent-mcp/");
    let without_single = prod.replace("SingleEntityKeyring", "");
    if is_isolated_cell_mod
        && (without_single.contains("EntityKeyring::from_env")
            || prod.contains("TriEntityCampaignPlan"))
    {
        findings.push(make_finding(
            "AGENT-ENTITY-CELL-ISOLATION-001",
            Severity::Critical,
            "Isolated EntityCell / SingleEntityKeyring / agent-mcp must never reference cross-entity EntityKeyring::from_env or TriEntityCampaignPlan",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_support_lead_inbound_outbound(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel.ends_with("support.rs")
        && (prod.contains("send_entity_email_with_cap")
            || prod.contains("send_entity_sms_with_cap")
            || prod.contains("social.x_recent_search")
            || prod.contains("publish_social_post"))
    {
        findings.push(make_finding(
            "AGENT-SUPPORT-LEAD-INBOUND-OUTBOUND-001",
            Severity::Critical,
            "Support agent is strictly inbound-only and must never publish outbound social/marketing or send direct email/SMS",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel.ends_with("crm_hygiene.rs") || rel.ends_with("lead.rs"))
        && (prod.contains("audit_entity_mailboxes_imap")
            || prod.contains("poll_secretary_inbox_once"))
    {
        findings.push(make_finding(
            "AGENT-SUPPORT-LEAD-INBOUND-OUTBOUND-001",
            Severity::Critical,
            "Lead agent is strictly outbound-only and must never poll IMAP support/secretary inboxes",
            file.to_path_buf(),
            1,
        ));
    }
}
fn check_secretary_sole_human_tunnel(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_sec = rel.ends_with("secretary_tunnel.rs") || rel.ends_with("secretary_imap.rs");
    if (rel.contains("agent-roles/") || rel.contains("roles/"))
        && !is_sec
        && (prod.contains("api.twilio.com/2010-04-01/Accounts/")
            || prod.contains("api.brevo.com/v3/transactionalSMS")
            || prod.contains("AUTH PLAIN"))
    {
        findings.push(make_finding(
            "AGENT-SECRETARY-SOLE-HUMAN-TUNNEL-001",
            Severity::Critical,
            "Only Secretary (secretary_tunnel.rs) may hold SecretaryCapability to send human SMTPS email or Twilio/Brevo SMS",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_secretary_email_and_twilio_auth(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans(prod, None, "process_secretary_inbound_email_if_authorized")
    {
        if !fn_body.contains("verify_trusted_auth_results")
            || !fn_body.contains("authorize_email")
            || !fn_body.contains("claim_immutable_nonce")
        {
            findings.push(make_finding(
                "SEC-SECRETARY-EMAIL-DMARC-RBAC-001",
                Severity::Critical,
                "Secretary inbound email handler must verify RFC 8601 Authentication-Results, TeamRoster::authorize_email, and ReplayGuard nonce",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_twilio_sms") {
        if !fn_body.contains("verify_twilio_webhook_signature")
            || !fn_body.contains("authorize_phone")
        {
            findings.push(make_finding(
                "SEC-TWILIO-WEBHOOK-HMAC-REPLAY-001",
                Severity::Critical,
                "webhook_twilio_sms must verify X-Twilio-Signature + ReplayGuard and TeamRoster::authorize_phone",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_crm_domain_veto_and_kv_prefix(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "collect_bucket_dups") {
        if !fn_body.contains("clean_company_domain") {
            findings.push(make_finding(
                "CRM-DEDUP-DOMAIN-VETO-AND-CURSOR-001",
                Severity::High,
                "CRM dedup must enforce a hard distinct-domain veto (clean_company_domain) before brand-name matching",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    if prod.contains("CANONICAL_KV_SYSTEM_PREAMBLE") {
        if let Some((_, rhs)) = prod.split_once("CANONICAL_KV_SYSTEM_PREAMBLE") {
            if let Some((_, body)) = rhs.split_once('=') {
                if let Some(semi) = body.find("\";") {
                    if body[..semi].len() < 480 {
                        findings.push(make_finding(
                            "LLM-KV-PREFIX-THRESHOLD-001",
                            Severity::High,
                            "CANONICAL_KV_SYSTEM_PREAMBLE must exceed >=128 tokens (>=480 chars) so llama-server --cache-reuse 128 triggers",
                            file.to_path_buf(),
                            1,
                        ));
                    }
                }
            }
        }
    }
}
