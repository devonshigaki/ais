use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round115_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if is_srv
        && (ctx.norm.ends_with("failover-worker.js") || ctx.norm.contains("relocated/r115/edge"))
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.contains("ALLOWED_WEBHOOK_HEADERS")
                && (!js.contains("x-brevo-webhook-token") || !js.contains("/webhooks/brevo/"))
            {
                findings.push(make_finding(
                    "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
                    Severity::High,
                    "Cloudflare failover-worker must allow x-brevo-webhook-token and include /webhooks/brevo/ in isAgentWebhookPathname",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        if prod.contains("public_unsubscribe_")
            || prod.contains("build_nurture_rfc5322_headers")
            || prod.contains("send_entity_nurture_email_with_cap")
            || prod.contains("execute_approved_outbox_job_with_oracle")
            || prod.contains("check_email_deliverability_budget")
        {
            check_nurture_rfc8058_and_transport_r115(ctx, prod, findings);
        }
        if prod.contains("webhook_twenty_approval")
            || prod.contains("compute_fellegi_sunter_identity_confidence")
            || prod.contains("stage_next_lead_nurture_task")
        {
            check_lead_disambiguation_and_email_prop_r115(ctx, prod, findings);
        }
    }
    if is_srv && (prod.contains("provision_brevo_async") || prod.contains("sync_postfix_sasl")) {
        check_srv_brevo_subdomain_r115(ctx, prod, findings);
    }
}

fn check_nurture_rfc8058_and_transport_r115(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "public_unsubscribe_get")
    {
        if !fn_body.contains("verify_unsubscribe_token")
            || fn_body.contains("record_email_suppression")
        {
            findings.push(make_finding(
                "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
                Severity::Critical,
                "public_unsubscribe_get must verify HMAC token and remain prefetch-safe (never mutate suppression state on GET)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "public_unsubscribe_post")
    {
        if !fn_body.contains("verify_unsubscribe_token")
            || !fn_body.contains("record_email_suppression")
        {
            findings.push(make_finding(
                "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
                Severity::Critical,
                "public_unsubscribe_post must verify HMAC token and call record_email_suppression",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "build_nurture_rfc5322_headers")
    {
        if !fn_body.contains("List-Unsubscribe:")
            || !fn_body.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click")
        {
            findings.push(make_finding(
                "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
                Severity::Critical,
                "build_nurture_rfc5322_headers must emit RFC 8058 List-Unsubscribe and List-Unsubscribe-Post: List-Unsubscribe=One-Click",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "send_entity_nurture_email_with_cap",
    ) {
        if !fn_body.contains("ZeroHumanEyesEnclave")
            || !fn_body.contains("check_email_deliverability_budget")
            || !fn_body.contains("nurture_from_email")
            || fn_body.contains("secretary_email")
        {
            findings.push(make_finding(
                "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
                Severity::Critical,
                "send_entity_nurture_email_with_cap must enforce ZeroHumanEyesEnclave denial, check_email_deliverability_budget, and nurture_from_email (@updates.)",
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
        if fn_body.contains("send_entity_nurture_email_with_cap") {
            let hitl_pos = fn_body.find("DraftStatus::Approved");
            let send_pos = fn_body.find("send_entity_nurture_email_with_cap");
            if hitl_pos.is_none() || send_pos.is_some_and(|s| hitl_pos.is_none_or(|h| h > s)) {
                findings.push(make_finding(
                    "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
                    Severity::Critical,
                    "execute_approved_outbox_job_with_oracle must enforce DraftStatus::Approved HITL gate before send_entity_nurture_email_with_cap",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "check_email_deliverability_budget")
    {
        if !fn_body.contains("ZeroHumanEyesEnclave")
            || !fn_body.contains("is_email_suppressed")
            || (!fn_body.contains("HARD_BOUNCE_RATE_MAX")
                && !fn_body.contains("HARD_BOUNCE_BPS_MAX"))
            || (!fn_body.contains("SPAM_RATE_MAX") && !fn_body.contains("SPAM_BPS_MAX"))
        {
            findings.push(make_finding(
                "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
                Severity::Critical,
                "check_email_deliverability_budget must enforce ZeroHumanEyesEnclave, suppression, hard-bounce rate, and spam circuit breakers",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_lead_disambiguation_and_email_prop_r115(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "webhook_twenty_approval")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("stage_next_lead_nurture_task")
            && compact.contains("lead_id,lead_name,lead_name,")
        {
            findings.push(make_finding(
                "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001",
                Severity::High,
                "webhook_twenty_approval must pass resolved lead_email (not lead_name) to stage_next_lead_nurture_task",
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
        if !fn_body.contains("current_employment_match") {
            findings.push(make_finding(
                "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001",
                Severity::High,
                "compute_fellegi_sunter_identity_confidence must penalize stale current_employment_match",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_srv_brevo_subdomain_r115(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "provision_brevo_async")
    {
        if fn_body.contains("nurture_subdomain")
            && (!fn_body.contains("apex_zone_domain") || fn_body.contains("zones?name={dom}"))
        {
            findings.push(make_finding(
                "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
                Severity::High,
                "provision_brevo_async must resolve Cloudflare zone ID via apex_zone_domain instead of querying subdomain zones",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_postfix_sasl") {
        if fn_body.contains("[smtp-relay.brevo.com]:587")
            && fn_body.contains("state.get(\"fc-com\")")
        {
            findings.push(make_finding(
                "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
                Severity::Critical,
                "sync_postfix_sasl must not append cross-entity fc-com catch-all fallback [smtp-relay.brevo.com]:587",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
