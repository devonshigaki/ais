use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round48_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.contains("compliance/rules/")
        || norm.contains("xtask/src/compliance/")
        || norm.contains("autoresearch-harness/")
        || norm.contains("boundary_rules/")
        || norm.contains("doctor/")
    {
        return;
    }

    if norm.ends_with(".mjs")
        || norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".js")
        || norm.ends_with(".yaml")
        || norm.ends_with(".yml")
    {
        check_web_and_edge_r48(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r48(file, &norm, &prod, findings);
}

fn check_web_and_edge_r48(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("failover-worker.js")
        || norm.contains("holdout_r48_edge.js")
        || norm.starts_with("relocated/")
    {
        if let Some(pos) = content.find("async function bufferWebhookToDo") {
            let tail = &content[pos..content.len().min(pos + 1800)];
            if tail.contains("arrayBuffer()")
                || !tail.contains("MAX_WEBHOOK_BYTES")
                || !tail.contains("sanitizeBufferedWebhookPath")
            {
                findings.push(make_finding(
                    "EDGE-BUFFER-BOUNDED-STREAM-AND-QUERY-STRIP-001",
                    Severity::Critical,
                    "bufferWebhookToDo must enforce MAX_WEBHOOK_BYTES stream cap (413) before DO RPC and strip secret query params via sanitizeBufferedWebhookPath",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if (norm.ends_with("next.config.mjs") && !norm.contains("examples/"))
        || norm.ends_with("site-config/src/next-config-base.mjs")
        || norm.contains("holdout_r48_next.mjs")
    {
        let delegates_site_config = content.contains("createNextIntlConfig")
            || content.contains("@freshcredit/site-config/next-config");
        let missing_csp = !delegates_site_config
            && (!content.contains("headers()") || !content.contains("Content-Security-Policy"));
        let prod_unsafe_eval = content.contains("'unsafe-eval'") && !content.contains("NODE_ENV");
        let legacy_xss = content.contains("1; mode=block");
        let dead_body_parser = content.contains("bodyParser:");
        if missing_csp || prod_unsafe_eval || legacy_xss || dead_body_parser {
            findings.push(make_finding(
                "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
                Severity::High,
                "next.config.mjs must define CSP headers, gate 'unsafe-eval' strictly to NODE_ENV === 'development', use X-XSS-Protection: 0, and omit legacy Pages api.bodyParser",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if ((norm.ends_with("app/layout.tsx") && !norm.contains("examples/"))
        || norm.contains("holdout_r48_layout_n8n.tsx"))
        && content.contains("n8n.zaplit.com")
    {
        findings.push(make_finding(
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
            Severity::Medium,
            "Retired n8n.zaplit.com preconnect/dns-prefetch hints must be removed from layout.tsx",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("zaplit-com/cloudbuild.yaml")
        || norm.ends_with("zaplit-org/cloudbuild.yaml")
        || norm.contains("holdout_r48_cloudbuild.yaml"))
        && (content.contains("N8N_WEBHOOK_SECRET") || content.contains("gcr/$PROJECT_ID"))
    {
        findings.push(make_finding(
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
            Severity::High,
            "cloudbuild.yaml must drop retired N8N_WEBHOOK_SECRET bindings and use valid gcr.io/$PROJECT_ID image host",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r48(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    check_rust_smtp_apollo_keyring_r48(file, norm, prod, findings);
    check_rust_stripe_support_r48(file, norm, prod, findings);
}

fn check_rust_smtp_apollo_keyring_r48(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("secretary_tunnel.rs")
        || norm.contains("holdout_r48_smtp.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "smtp_expect_code") {
            if fn_body.contains("read_line(")
                || !fn_body.contains(".take(")
                || !fn_body.contains("ends_with(b\"\\n\")")
            {
                findings.push(make_finding(
                    "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
                    Severity::High,
                    "smtp_expect_code must bound reply lines via .take(8192) and reject lines lacking LF",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "send_entity_email_with_cap") {
            if !fn_body.contains("build_rfc5322_headers")
                && (!fn_body.contains("Date:") || !fn_body.contains("Message-ID:"))
            {
                findings.push(make_finding(
                    "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
                    Severity::High,
                    "send_entity_email_with_cap must emit RFC 5322 Date and Message-ID headers",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "build_rfc5322_headers") {
            if !fn_body.contains("Date:") || !fn_body.contains("Message-ID:") {
                findings.push(make_finding(
                    "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
                    Severity::High,
                    "build_rfc5322_headers must emit RFC 5322 Date and Message-ID headers",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("agent-service/src/lib.rs")
        || norm.contains("holdout_r48_apollo_hdr.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_apollo_phone_inner") {
            if fn_body.contains("q.get(\"token\")")
                || fn_body.contains("Query(")
                || !fn_body.contains("x-apollo-webhook-token")
            {
                findings.push(make_finding(
                    "WEBHOOK-NO-QUERY-SECRET-TOKEN-001",
                    Severity::Critical,
                    "webhook_apollo_phone_inner must authenticate strictly via x-apollo-webhook-token header and reject URL query tokens (CWE-598)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("entity_cell_crypto.rs")
        || norm.contains("holdout_r48_keyring.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, Some("SingleEntityKeyring"), "insert_secret")
        {
            if !fn_body.contains("invalidate_for_secret_slot") && !fn_body.contains("oauth_cache") {
                findings.push(make_finding(
                    "OAUTH-ROTATION-INVALIDATE-CACHE-001",
                    Severity::High,
                    "SingleEntityKeyring::insert_secret must invalidate cached OAuth sessions on secret rotation",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_stripe_support_r48(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("billing_security.rs")
        || norm.contains("holdout_r48_stripe.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_stripe_summary") {
            if !fn_body.contains("summarize_stripe_subscriptions")
                && !fn_body.contains("fetch_stripe_summary_with_base")
                && (!fn_body.contains("pause_collection")
                    || !fn_body.contains("interval_count")
                    || !fn_body.contains("amount_refunded"))
            {
                findings.push(make_finding(
                    "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
                    Severity::High,
                    "Stripe summary must account for quantity, interval_count, pause_collection, captured, and partial amount_refunded",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "summarize_stripe_subscriptions") {
            if !fn_body.contains("pause_collection")
                || !fn_body.contains("interval_count")
                || !fn_body.contains("quantity")
            {
                findings.push(make_finding(
                    "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
                    Severity::High,
                    "summarize_stripe_subscriptions must account for pause_collection, quantity, and interval_count",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "summarize_stripe_charges") {
            if !fn_body.contains("captured") || !fn_body.contains("amount_refunded") {
                findings.push(make_finding(
                    "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
                    Severity::High,
                    "summarize_stripe_charges must enforce captured != false and subtract partial amount_refunded",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("support.rs")
        || norm.contains("holdout_r48_support.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "persist_form_to_twenty_crm") {
            if fn_body.contains("emails.primaryEmail")
                && !fn_body.contains("url_encode_component")
                && !fn_body.contains("percent_encode")
            {
                findings.push(make_finding(
                    "CRM-EMAIL-DEDUPE-PERCENT-ENCODE-001",
                    Severity::High,
                    "persist_form_to_twenty_crm must percent-encode emails.primaryEmail filter queries so +tag subaddresses deduplicate cleanly",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
