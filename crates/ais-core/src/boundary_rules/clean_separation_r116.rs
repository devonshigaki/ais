use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round116_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        && (ctx.norm.ends_with("failover-worker.js") || ctx.norm.contains("relocated/r116/edge"))
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.contains("isAgentWebhookPathname") && js.contains("isPublicBurstGet") {
                let mut burst_ok = true;
                if let Some(pos) = js.find("function isPublicBurstGet") {
                    let win: String = js[pos..].chars().take(700).collect();
                    if !win.contains("/public/v1/") || !win.contains("/webhooks/") {
                        burst_ok = false;
                    }
                }
                let mut hook_ok = true;
                if let Some(pos) = js.find("function isAgentWebhookPathname") {
                    let win: String = js[pos..].chars().take(900).collect();
                    if !win.contains("/public/v1/unsubscribe/") {
                        hook_ok = false;
                    }
                }
                if let Some(pos) = js.find("function isWebhookRoute") {
                    let win: String = js[pos..].chars().take(400).collect();
                    if !win.contains("/public/v1/unsubscribe/") {
                        hook_ok = false;
                    }
                }
                if !burst_ok || !hook_ok {
                    findings.push(make_finding(
                        "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
                        Severity::Critical,
                        "Edge failover-worker must buffer POST /public/v1/unsubscribe/ and exclude /public/v1/ + /webhooks/ from isPublicBurstGet",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        if prod.contains("process_due_outbox_jobs_full")
            || prod.contains("record_lead_engagement_halt")
        {
            check_nurture_outbox_and_halt_r116(ctx, prod, findings);
        }
        if prod.contains("process_qualified_lead_handoff")
            || prod.contains("stage_nurture_email_in_twenty_crm")
        {
            check_lead_fellegi_and_verified_nurture_r116(ctx, prod, findings);
        }
        if prod.contains("build_nurture_rfc5322_headers")
            || prod.contains("check_email_deliverability_budget")
        {
            check_rfc2047_and_cadence_cap_r116(ctx, prod, findings);
        }
    }
}

fn check_nurture_outbox_and_halt_r116(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "process_due_outbox_jobs_full")
    {
        if fn_body.contains("NURTURE_EMAIL")
            && (!fn_body.contains("warmup_daily_cap_reached")
                || !fn_body.contains("recipient_cooldown_active")
                || !fn_body.contains("cancel_nurture_job_terminal"))
        {
            findings.push(make_finding(
                "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
                Severity::High,
                "process_due_outbox_jobs_full must defer transient NURTURE_EMAIL deliverability caps and terminally cancel permanent suppressions",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "record_lead_engagement_halt")
    {
        if !fn_body.contains("cancel_pending_nurture_jobs_in_tx")
            && !fn_body.contains("NURTURE_EMAIL")
        {
            findings.push(make_finding(
                "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
                Severity::High,
                "record_lead_engagement_halt must cancel queued NURTURE_EMAIL outbox jobs on booking/agreement/reply halt",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_lead_fellegi_and_verified_nurture_r116(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "process_qualified_lead_handoff")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("apollo_primary_domain:&email_domain")
            || compact.contains("ifis_apollo_saved{\"high\"}")
            || (fn_body.contains("stage_nurture_email_in_twenty_crm")
                && !fn_body.contains("cold_email_verified"))
        {
            findings.push(make_finding(
                "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
                Severity::High,
                "process_qualified_lead_handoff must pass independent apollo_primary_domain, avoid hardcoded high match_confidence, and gate cold nurture drafts on verified email status",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "stage_nurture_email_in_twenty_crm")
    {
        if !fn_body.contains("/rest/nurtureEmails?filter=") {
            findings.push(make_finding(
                "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
                Severity::High,
                "stage_nurture_email_in_twenty_crm must deduplicate existing /rest/nurtureEmails by recipientEmail and nurtureStage before POST",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_rfc2047_and_cadence_cap_r116(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "build_nurture_rfc5322_headers")
    {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.contains("encode_rfc2047_unstructured(subject)")
            || !compact.contains("format_rfc5322_display_phrase(")
            || fn_body.contains("From: \\\"{")
        {
            findings.push(make_finding(
                "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
                Severity::High,
                "build_nurture_rfc5322_headers must encode non-ASCII Subject/From phrase via 7-bit RFC 2047 without quoting encoded-words",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "check_email_deliverability_budget")
    {
        if !fn_body.contains("MIN_RECIPIENT_COOLDOWN_SECS")
            || !fn_body.contains("MAX_TOUCHES_PER_RECIPIENT")
        {
            findings.push(make_finding(
                "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
                Severity::High,
                "check_email_deliverability_budget must enforce MIN_RECIPIENT_COOLDOWN_SECS and MAX_TOUCHES_PER_RECIPIENT",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
