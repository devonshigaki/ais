use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round157_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    check_web_r157(ctx, findings);

    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx.norm.ends_with("shigaki-srv/src/ops/posthog.rs")
            || ctx.norm.contains("r157/posthog.rs"))
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for body in extract_all_rust_fn_spans(prod, None, "run_provision_posthog_inner") {
                if !body.contains("POSTHOG_API_KEY_") {
                    findings.push(make_finding(
                        "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002",
                        Severity::High,
                        "posthog.rs must sync POSTHOG_API_KEY_{sfx} into sovereign-agent-secrets so canary phc_ checks execute",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_agents_keyring_r157(ctx, prod, findings);
    check_agents_mail_audit_r157(ctx, prod, findings);
}

fn check_web_r157(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("components/error-boundary.tsx")
        || ctx.norm.contains("r157/error-boundary.tsx"))
        && (ctx.raw.contains("window.Sentry") || !ctx.raw.contains("capturePostHogException"))
    {
        findings.push(make_finding(
            "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004",
            Severity::High,
            "error-boundary.tsx must report uncaught React errors via capturePostHogException (never dead window.Sentry)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("components/posthog-tracker.tsx")
        || ctx.norm.contains("r157/posthog-tracker.tsx"))
        && (!ctx.raw.contains("'captureException'")
            || !ctx.raw.contains("capturePostHogException")
            || ctx.raw.contains("capture('$exception'")
            || ctx.raw.contains("capture(\"$exception\""))
    {
        findings.push(make_finding(
            "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004",
            Severity::High,
            "posthog-tracker.tsx must queue captureException on the loader stub and call captureException (never capture('$exception'))",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx
        .norm
        .ends_with("packages/@zaplit/forms/src/submission.ts")
        || ctx
            .norm
            .ends_with("tisming/components/sections/contact.tsx")
        || ctx.norm.contains("r157/submission.ts"))
        && !ctx.raw.contains("Contact Form Submitted")
    {
        findings.push(make_finding(
            "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004",
            Severity::High,
            "Marketing form submission handlers must emit Contact Form Submitted conversion events matching sensors.rs",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_keyring_r157(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-core/src/entity_cell_crypto.rs")
        || ctx.norm.contains("r157/entity_cell_crypto.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "from_env_for") {
            if !body.contains("\"POSTHOG_API_KEY\"") || !body.contains("POSTHOG_API_KEY_") {
                findings.push(make_finding(
                    "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002",
                    Severity::High,
                    "SingleEntityKeyring::from_env_for must load POSTHOG_API_KEY from POSTHOG_API_KEY_{p} for phc_ canary bijection",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_mail_audit_r157(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("agent-roles/src/mail_audit.rs")
        && !ctx.norm.contains("r157/mail_audit.rs")
    {
        return;
    }

    let mut admin_or_dmarc_bad = false;
    for fn_name in [
        "audit_single_mailbox_over_stream",
        "audit_entity_mailboxes_with_creds",
    ] {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !body.contains("is_privileged_admin_mailbox") {
                admin_or_dmarc_bad = true;
            }
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
        if !body.contains("starts_with(\"dmarc\")") {
            admin_or_dmarc_bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
        if !body.contains("is_rfc7489_dmarc_or_tlsrpt_report")
            || !body.contains("is_privileged_admin_mailbox")
        {
            admin_or_dmarc_bad = true;
        }
    }
    if admin_or_dmarc_bad {
        findings.push(make_finding(
            "AGT-MAIL-AUDIT-ADMIN-ISOLATION-AND-RFC7489-DMARC-R157-001",
            Severity::Critical,
            "mail_audit.rs must enforce is_privileged_admin_mailbox on master-user IMAP sessions and classify RFC 7489 DMARC reports as automated",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let mut phish_bad = false;
    for body in extract_all_rust_fn_spans(prod, None, "is_credential_phishing_or_solicitation") {
        if !body.contains("viaedocs")
            || !body.contains("amazon partnership")
            || !body.contains("positive review on trustpilot")
        {
            phish_bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
        if !body.contains("detect_cross_domain_template_burst_subjects") {
            phish_bad = true;
        }
    }
    if phish_bad {
        findings.push(make_finding(
            "AGT-MAIL-PHISHING-EDOCS-REVIEW-SCAM-FILTER-R157-003",
            Severity::High,
            "mail_audit.rs must filter spoofed eDocs lures, paid review scams, FBA pitches, and cross-domain SDR template bursts",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
