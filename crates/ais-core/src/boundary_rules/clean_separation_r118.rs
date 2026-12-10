use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round118_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        if prod.contains("update_nurture_delivery_status") || prod.contains("webhook_brevo_events")
        {
            check_brevo_wire_agents_r118(ctx, prod, findings);
        }
        if prod.contains("record_lead_engagement_halt")
            || prod.contains("execute_approved_outbox_job_with_oracle")
            || prod.contains("run_entity_eod_email_audit")
        {
            check_bidirectional_optout_and_reply_halt_r118(ctx, prod, findings);
        }
        if prod.contains("build_enriched_person_patch") {
            check_enrich_entity_separation_r118(ctx, prod, findings);
        }
        if prod.contains("process_qualified_lead_handoff")
            || prod.contains("score_lead_deterministically")
            || prod.contains("compute_fellegi_sunter_identity_confidence")
        {
            check_fellegi_and_word_boundary_r118(ctx, prod, findings);
        }
        if prod.contains("public_unsubscribe_post") {
            check_rfc8058_post_intent_r118(ctx, prod, findings);
        }
    }

    if is_srv {
        if prod.contains("provision_brevo_async") {
            check_brevo_put_upsert_srv_r118(ctx, prod, findings);
        }
        if prod.contains("sync_postfix_sasl") {
            check_postfix_sender_sasl_srv_r118(ctx, prod, findings);
        }
        if prod.contains("check_mta_sts_and_dns") {
            check_subdomain_dns_verify_srv_r118(ctx, prod, findings);
        }
    }
}

fn check_brevo_wire_agents_r118(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "update_nurture_delivery_status")
    {
        if !fn_body.contains("\"hard_bounce\"")
            || !fn_body.contains("\"invalid_email\"")
            || !fn_body.contains("\"soft_bounce\"")
        {
            findings.push(make_finding(
                "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
                Severity::Critical,
                "update_nurture_delivery_status must match Brevo wire snake_case events (hard_bounce, soft_bounce, invalid_email)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "webhook_brevo_events") {
        if !fn_body.contains("\"hard_bounce\"")
            || !fn_body.contains("\"invalid_email\"")
            || !fn_body.contains("as_array")
        {
            findings.push(make_finding(
                "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
                Severity::Critical,
                "webhook_brevo_events must support batched array payloads and snake_case hard_bounce/invalid_email",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_bidirectional_optout_and_reply_halt_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "record_lead_engagement_halt")
    {
        if !fn_body.contains("extract_bare_email") {
            findings.push(make_finding(
                "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
                Severity::High,
                "record_lead_engagement_halt must normalize contact_key via extract_bare_email",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "execute_approved_outbox_job_with_oracle",
    ) {
        if fn_body.contains("NURTURE_EMAIL")
            && fn_body.contains("send_entity_nurture_email_with_cap")
            && !fn_body.contains("is_twenty_person_opted_out_live")
        {
            findings.push(make_finding(
                "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
                Severity::High,
                "execute_approved_outbox_job_with_oracle must check live Twenty nurtureOptOut before sending NURTURE_EMAIL",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_entity_eod_email_audit")
    {
        if fn_body.contains("record_lead_engagement_halt")
            && (!fn_body.contains("audit_entity_mailboxes_imap_with_nurture_ledger")
                || !fn_body.contains("inbound_prospect_reply"))
        {
            findings.push(make_finding(
                "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
                Severity::High,
                "run_entity_eod_email_audit must pass nurture ledger into IMAP audit and halt on inbound_prospect_reply",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_enrich_entity_separation_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "build_enriched_person_patch")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("entity:agent_core::EntitySlug::FreshcreditCom")
            || compact.contains("entity:EntitySlug::FreshcreditCom")
        {
            findings.push(make_finding(
                "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
                Severity::High,
                "build_enriched_person_patch must use caller entity rather than hardcoding EntitySlug::FreshcreditCom",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_fellegi_and_word_boundary_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "process_qualified_lead_handoff")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("resolve_apollo_firmographics(mcp,store,Some(&email_domain)")
            || (fn_body.contains("compute_fellegi_sunter_identity_confidence")
                && !fn_body.contains("inbound_unverified"))
        {
            findings.push(make_finding(
                "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
                Severity::High,
                "process_qualified_lead_handoff must avoid email_domain echo lookup and treat unauthenticated web forms as inbound_unverified",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "score_lead_deterministically")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if !fn_body.contains("text_matches_icp_keyword")
            || compact.contains("icp_keywords.iter().any(|kw|combined.contains(kw))")
            || fn_body.contains("combined.contains(\"ai\")")
            || fn_body.contains("role_low.contains(")
        {
            findings.push(make_finding(
                "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
                Severity::High,
                "score_lead_deterministically must use word-boundary token matching (text_matches_icp_keyword) instead of substring .contains()",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "compute_fellegi_sunter_identity_confidence",
    ) {
        if !fn_body.contains("sub_d.ends_with") {
            findings.push(make_finding(
                "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
                Severity::High,
                "compute_fellegi_sunter_identity_confidence must support symmetric subdomain matching (sub_d.ends_with)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_rfc8058_post_intent_r118(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "public_unsubscribe_post")
    {
        if !fn_body.contains("One-Click") || !fn_body.contains("List-Unsubscribe") {
            findings.push(make_finding(
                "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001",
                Severity::Critical,
                "public_unsubscribe_post must validate explicit List-Unsubscribe=One-Click intent across urlencoded and multipart/form-data",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_brevo_put_upsert_srv_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "provision_brevo_async")
    {
        if fn_body.contains("/v3/webhooks")
            && (!fn_body.contains("webhooks?type=transactional")
                || !fn_body.contains("Method::PUT"))
        {
            findings.push(make_finding(
                "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
                Severity::High,
                "provision_brevo_async must upsert existing Brevo webhooks via GET + PUT /v3/webhooks/{id}",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_postfix_sender_sasl_srv_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_postfix_sasl") {
        if fn_body.contains("/etc/postfix/sasl_passwd")
            && !fn_body.contains("smtp_sender_dependent_authentication")
        {
            findings.push(make_finding(
                "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
                Severity::Critical,
                "sync_postfix_sasl must enable smtp_sender_dependent_authentication = yes via postconf -e",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_subdomain_dns_verify_srv_r118(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "check_mta_sts_and_dns")
    {
        if (fn_body.contains("CF_MAIL_DOMAINS") || fn_body.contains("mail-relay-entities.json"))
            && !fn_body.contains("validate_nurture_subdomain_dns")
        {
            findings.push(make_finding(
                "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001",
                Severity::High,
                "check_mta_sts_and_dns must validate SPF and DMARC on provisioned nurture subdomains via validate_nurture_subdomain_dns",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
