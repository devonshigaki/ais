use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const PHANTOM_AGENT_HOSTS: &[&str] = &[
    "agents.zaplit.com",
    "agents.tism.ing",
    "agents.freshcredit.com",
    "agents.freshcredit.org",
    "agents.freshcredit.xyz",
    "agents.freshprotocol.org",
    "webhooks.freshcredit.org",
    "webhooks.freshcredit.xyz",
    "webhooks.zaplit.com",
    "webhooks.tism.ing",
];

pub(super) fn check_round119_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_agents || is_srv || is_fc {
        check_phantom_agent_subdomains_r119(ctx, findings);
    }

    if is_srv
        && (ctx.norm.ends_with("failover-worker.js")
            || ctx.norm.contains("relocated/r119/edge")
            || ctx.norm.contains("unseen_r119_edge"))
    {
        check_edge_public_no_stateless_loop_r119(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        if prod.contains("webhook_twilio_sms") {
            check_twilio_host_aware_hmac_r119(ctx, prod, findings);
        }
        if prod.contains("sync_twenty_people_cursor")
            || prod.contains("stage_next_lead_nurture_task")
        {
            check_nurture_stage24_and_twenty_optout_r119(ctx, prod, findings);
        }
        if prod.contains("scheduled_meetings") {
            check_scheduled_meetings_entity_guard_r119(ctx, prod, findings);
        }
        if prod.contains("phipson_smyth_platform_pvals")
            || prod.contains("compute_martingale_simplex_pvals")
            || prod.contains("compute_by_fdr_summary")
        {
            check_bandit_seq_perm_and_fdr_count_r119(ctx, prod, findings);
        }
        if prod.contains("publish_x")
            || prod.contains("publish_bluesky")
            || prod.contains("publish_instagram_single_image")
        {
            check_social_publish_wire_limits_r119(ctx, prod, findings);
        }
        if prod.contains("sweep_platform_health")
            || prod.contains("sweep_research_and_event_intel")
            || prod.contains("secretary_security_posture")
        {
            check_sweeps_keyring_and_active_repos_r119(ctx, prod, findings);
        }
    }
}

fn check_phantom_agent_subdomains_r119(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let body = if ctx.norm.ends_with(".rs") {
        ctx.rust_prod.as_deref()
    } else if ctx.norm.ends_with(".js")
        || ctx.norm.ends_with(".mjs")
        || ctx.norm.ends_with(".ts")
        || ctx.norm.ends_with(".tsx")
    {
        ctx.js_prod.as_deref()
    } else if ctx.norm.ends_with(".yml") || ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".tf")
    {
        Some(ctx.raw)
    } else {
        None
    };
    let Some(text) = body else {
        return;
    };
    if let Some(hit) = PHANTOM_AGENT_HOSTS.iter().find(|&&h| text.contains(h)) {
        findings.push(make_finding(
            "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
            Severity::Critical,
            format!("Phantom NXDOMAIN Sovereign agent/webhook host '{hit}' referenced; route via canonical apex domain or webhooks.freshcredit.com"),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_edge_public_no_stateless_loop_r119(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(js) = ctx.js_prod.as_deref() else {
        return;
    };
    if !js.contains("STATELESS_GCP_FALLBACK[host]") {
        return;
    }
    let helper_ok = js
        .find("function isSovereignAgentPublicPath")
        .is_some_and(|pos| {
            let win: String = js[pos..].chars().take(240).collect();
            win.contains("/public/v1/") && win.contains("/media/")
        });
    let indep_ok = js
        .find("function handleIndependentEntityFetch")
        .is_none_or(|pos| {
            let win: String = js[pos..].chars().take(2400).collect();
            !win.contains("STATELESS_GCP_FALLBACK[host]")
                || win.contains("!isSovereignAgentPublicPath")
        });
    let fc_ok = js
        .find("function tryDispatchWebhookOrStateless")
        .is_none_or(|pos| {
            let win: String = js[pos..].chars().take(1200).collect();
            !win.contains("STATELESS_GCP_FALLBACK[host]")
                || win.contains("!isSovereignAgentPublicPath")
        });
    if !helper_ok || !indep_ok || !fc_ok {
        findings.push(make_finding(
            "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001",
            Severity::Critical,
            "failover-worker must exclude /public/v1/ and /media/ via isSovereignAgentPublicPath from STATELESS_GCP_FALLBACK to prevent Cloud Run SSR loops",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_twilio_host_aware_hmac_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "webhook_twilio_sms") {
        if (fn_body.contains("check_twilio_webhook_sig")
            || fn_body.contains("verify_twilio_webhook_signature"))
            && (!fn_body.contains("webhook_public_base") || !fn_body.contains("\"host\""))
        {
            findings.push(make_finding(
                "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
                Severity::High,
                "webhook_twilio_sms must validate incoming Host against entity.webhook_public_base() before Twilio HMAC verification",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_nurture_stage24_and_twenty_optout_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_twenty_people_cursor")
    {
        if fn_body.contains("crm.people_cursor")
            && (!fn_body.contains("nurtureOptOut") || !fn_body.contains("record_email_suppression"))
        {
            findings.push(make_finding(
                "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001",
                Severity::High,
                "sync_twenty_people_cursor must mirror Twenty Person.nurtureOptOut into record_email_suppression",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "stage_next_lead_nurture_task")
    {
        if fn_body.contains("upsert_lead_nurture_stage") && !fn_body.contains("is_email_suppressed")
        {
            findings.push(make_finding(
                "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001",
                Severity::High,
                "stage_next_lead_nurture_task must gate Stage 2-4 follow-up tasks on !is_email_suppressed",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_scheduled_meetings_entity_guard_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in [
        "cancel_scheduled_meeting",
        "list_upcoming_scheduled_meetings",
        "mark_meeting_reminder_sent",
    ] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if (compact.contains("UPDATEscheduled_meetings")
                || compact.contains("FROMscheduled_meetings"))
                && !compact.contains("entity=?")
            {
                findings.push(make_finding(
                    "CELL-STORE-MEETING-ENTITY-GUARD-001",
                    Severity::High,
                    format!(
                        "{fn_name} must scope scheduled_meetings queries with explicit entity=?"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_bandit_seq_perm_and_fdr_count_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in [
        "phipson_smyth_platform_pvals",
        "compute_martingale_simplex_pvals",
        "compute_legacy_block_perm_pvals_uncensored",
        "compute_martingale_simplex_pvals_uncensored",
    ] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("REFINEMENT_GATE") {
                findings.push(make_finding(
                    "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
                    Severity::High,
                    format!("{fn_name} must use globally super-uniform Besag-Clifford sequential Monte Carlo rather than biased fixed two-stage REFINEMENT_GATE"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    for fn_name in ["compute_by_fdr_summary", "compute_by_fdr_summary_with_q"] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("phipson_smyth_platform_pvals")
                && fn_body.contains("(by_hits, snips.len())")
            {
                findings.push(make_finding(
                    "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
                    Severity::High,
                    format!("{fn_name} must return eligible_p_vals.len() rather than snips.len() as the BY-FDR hypothesis count"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_social_publish_wire_limits_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "publish_x") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("iftext.contains(url){text.to_string()}") {
            findings.push(make_finding(
                "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
                Severity::High,
                "publish_x must enforce 280-weighted-unit ceiling even when text already embeds target_url",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "publish_bluesky") {
        if fn_body.contains("createRecord")
            && !fn_body.contains("format_bluesky_post_text")
            && !fn_body.contains("BSKY_MAX_CHARS")
        {
            findings.push(make_finding(
                "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
                Severity::High,
                "publish_bluesky must enforce 300-char / 3000-byte Lexicon limit across all URL and no-URL branches",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "publish_instagram_single_image")
    {
        if fn_body.contains("/media_publish")
            && (!fn_body.contains("fields=status_code") || !fn_body.contains("\"FINISHED\""))
        {
            findings.push(make_finding(
                "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
                Severity::High,
                "publish_instagram_single_image must poll GET /{cid}?fields=status_code until FINISHED on media_publish readiness errors",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_sweeps_keyring_and_active_repos_r119(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sweep_platform_health")
    {
        if fn_body.contains("GITHUB_AUDIT_REPOS") && fn_body.contains("FreshCredit/simulator") {
            findings.push(make_finding(
                "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
                Severity::High,
                "sweep_platform_health must not poll retired FreshCredit/simulator repository",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sweep_research_and_event_intel")
    {
        if fn_body.contains("std::env::var(\"OPENALEX_AUTHORS_URL\")") {
            findings.push(make_finding(
                "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
                Severity::High,
                "sweep_research_and_event_intel must read OPENALEX_AUTHORS_URL via SingleEntityKeyring rather than global env",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "execute_secretary_tool_call")
    {
        if fn_body.contains("secretary_security_posture") && fn_body.contains("DMARC p=reject,") {
            findings.push(make_finding(
                "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
                Severity::High,
                "secretary_security_posture must not attest unqualified DMARC p=reject before subdomain cutover",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
