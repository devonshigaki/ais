use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round155_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    if ctx.norm.contains("/Users/devonshigaki/")
        || ctx.norm.contains("/home/shigaki89/")
        || ctx.norm.ends_with("/*.db")
    {
        findings.push(make_finding(
            "CLEAN-SEP-NO-NESTED-HOST-PATH-POLLUTION-R155-001",
            Severity::Critical,
            "Workspace must not contain nested host path prefixes or literal '*.db' glob artifacts",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv
        && (ctx.norm.ends_with("shigaki-srv/src/ops/posthog.rs")
            || ctx.norm.contains("r155/posthog.rs"))
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for body in extract_all_rust_fn_spans(prod, None, "run_provision_posthog_inner") {
                if !body.contains("crm-zaplit-secrets") || !body.contains("crm-tism-secrets") {
                    findings.push(make_finding(
                        "WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005",
                        Severity::High,
                        "posthog.rs must sync POSTHOG_API_KEY across zaplit/crm-zaplit-secrets and personal-tism/crm-tism-secrets",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    let has_self_hosted_ph = ctx.raw.contains("https://analytics.freshcredit.com");
    if (ctx.norm.ends_with("zaplit-com/next.config.mjs")
        || ctx.norm.ends_with("zaplit-org/next.config.mjs")
        || ctx.norm.ends_with("tisming/next.config.mjs")
        || ctx.norm.ends_with("r155/zaplit_next.config.mjs")
        || ctx.norm.ends_with("r155/tism_next.config.mjs"))
        && (!ctx.raw.contains("skipTrailingSlashRedirect")
            || (!has_self_hosted_ph
                && (!ctx.raw.contains("us-assets.i.posthog.com/static/:path*")
                    || !ctx.raw.contains("us.i.posthog.com/:path*"))))
    {
        findings.push(make_finding(
            "WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005",
            Severity::High,
            "Marketing Next.js configs must proxy PostHog /static/, /array/, and catch-all routes to self-hosted https://analytics.freshcredit.com with skipTrailingSlashRedirect",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if !is_agents {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_agents_secretary_r155(ctx, prod, findings);
    check_agents_canary_and_media_r155(ctx, prod, findings);
    check_agents_fts_rag_r155(ctx, prod, findings);

    fn check_agents_secretary_r155(
        ctx: &RoundScanCtx<'_>,
        prod: &str,
        findings: &mut Vec<Finding>,
    ) {
        if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
            || ctx.norm.contains("r155/secretary_imap.rs")
        {
            for body in extract_all_rust_fn_spans(prod, None, "should_trash_secretary_garbage") {
                if !body.contains("has_authenticated_dmarc_or_dkim_pass")
                    || !body.contains("is_confirmed_spam_headers")
                {
                    findings.push(make_finding(
                    "AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002",
                    Severity::Critical,
                    "should_trash_secretary_garbage must preserve DMARC/DKIM-verified non-spam transactional/OTP emails in INBOX",
                    ctx.file.to_path_buf(),
                    1,
                ));
                    break;
                }
            }
            for body in extract_all_rust_fn_spans(prod, None, "poll_secretary_inbox_once") {
                if !body.contains("extract_verified_local_hard_bounce_recipient")
                    || !body.contains("is_known_outbound_or_crm_contact")
                {
                    findings.push(make_finding(
                    "AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002",
                    Severity::Critical,
                    "poll_secretary_inbox_once must gate DSN bounce suppression on trusted local MTA provenance and known outbound/CRM contacts",
                    ctx.file.to_path_buf(),
                    1,
                ));
                    break;
                }
            }
        }
    }

    fn check_agents_canary_and_media_r155(
        ctx: &RoundScanCtx<'_>,
        prod: &str,
        findings: &mut Vec<Finding>,
    ) {
        if ctx.norm.ends_with("agent-mcp/src/satellites.rs")
            || ctx.norm.contains("r155/satellites.rs")
        {
            for body in extract_all_rust_fn_spans(prod, None, "run_8satellite_integration_canary") {
                if !body.contains("verify_posthog_canary_cached")
                    || !body.contains("verify_imaps_tls_greeting")
                {
                    findings.push(make_finding(
                    "AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003",
                    Severity::High,
                    "run_8satellite_integration_canary must use TTL-cached authenticated PostHog validation and IMAPS TLS greeting",
                    ctx.file.to_path_buf(),
                    1,
                ));
                    break;
                }
            }
        }
        if ctx.norm.ends_with("agent-core/src/inference.rs")
            || ctx.norm.contains("r155/inference.rs")
        {
            for body in extract_all_rust_fn_spans(prod, None, "generate_image_b64") {
                if !body.contains("image_gen_url.trim()") {
                    findings.push(make_finding(
                    "AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003",
                    Severity::High,
                    "generate_image_b64 must fail fast before rent_with_retry when AGENT_IMAGE_URL is empty or loopback-offline",
                    ctx.file.to_path_buf(),
                    1,
                ));
                    break;
                }
            }
        }
    }

    fn check_agents_fts_rag_r155(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
        if ctx.norm.ends_with("agent-core/src/agent_store.rs")
            || ctx.norm.contains("r155/agent_store.rs")
        {
            for body in extract_all_rust_fn_spans(prod, None, "search_context_exemplars") {
                if !body.contains("build_safe_fts5_or_query")
                    || !body.contains("bm25(context_exemplars_fts, 0.0, 0.0, 5.0, 1.0) ASC")
                {
                    findings.push(make_finding(
                    "AGT-FTS5-BM25-QUOTED-QUERY-AND-ROLE-RAG-R155-004",
                    Severity::High,
                    "agent_store search_context_exemplars must quote-escape FTS5 syntax operators and order by weighted bm25 ASC",
                    ctx.file.to_path_buf(),
                    1,
                ));
                    break;
                }
            }
        }
    }
}
