use super::make_finding;
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round9_and_10_unified_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let prod = if rel_str.ends_with(".rs") {
        crate::ast::strip_cfg_test_blocks(content)
    } else {
        content.to_string()
    };

    if rel_str.ends_with("routes/webhooks/stripe.rs")
        && (!prod.contains("is_valid_stripe_livemode")
            || !prod.contains("verify_stripe_connect_account_scope"))
    {
        findings.push(make_finding(
            "STRIPE-CONNECT-WEBHOOK-ACCT-002",
            Severity::Critical,
            "Stripe webhook handler must enforce production livemode and Connect event.account tenant scope",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("workers/media-processor/src/hpke.rs")
        && prod.contains("pub fn open_bytes_rfc9180")
        && (!prod.contains("expected_info") || !prod.contains("expected_aad"))
    {
        findings.push(make_finding(
            "HPKE-CONTEXT-PIN-002",
            Severity::Critical,
            "RFC 9180 HPKE open_bytes_rfc9180 must verify caller-pinned expected_info and expected_aad digests",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("meet/auth-rs/src/main.rs")
        && (!prod.contains("MAX_HEADER_BYTES")
            || !prod.contains("MAX_HEADERS")
            || !prod.contains("431 Request Header Fields Too Large"))
    {
        findings.push(make_finding(
            "RAW-HTTP-431-BOUND-002",
            Severity::Critical,
            "Raw HTTP auth server must bound header bytes/count and emit HTTP/1.1 431 Request Header Fields Too Large",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("engine/src/repositories/data_plane.rs")
        || rel_str.ends_with("mcp/src/db/budget.rs"))
        && (prod.contains("spent_epsilon = data_plane_tenant_privacy_budget.spent_epsilon + excluded.spent_epsilon")
            || prod.contains("r.get::<f64>(1).unwrap_or(cap)")
            || prod.contains("r.get::<f64>(2).unwrap_or(cap)"))
    {
        findings.push(make_finding(
            "DP-DURABLE-NANO-PARITY-002",
            Severity::Critical,
            "Durable DP budget SQLite ledger must use integer nano-epsilon rounding and fail closed on corrupt cohort rows",
            file.to_path_buf(),
            1,
        ));
    }
    check_round10_unified_rules(file, rel_str, &prod, findings);

fn check_round10_unified_rules(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("jobs/webhook_processor.rs")
        && (!prod.contains("status = 'failed'") || !prod.contains("retry_count, 0) < 5"))
    {
        findings.push(make_finding(
            "OUTBOX-FAILED-RECLAIM-001",
            Severity::Critical,
            "Webhook outbox claim_pending_events must reclaim retryable status = 'failed' events (< 5 retries)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("jobs/webhook_processor_providers.rs")
        && (!prod.contains("verify_outbox_stripe_scope")
            || !prod.contains("validate_bolt_outbox_payload")
            || !prod.contains("amount_received"))
    {
        findings.push(make_finding(
            "OUTBOX-FAILED-RECLAIM-001",
            Severity::Critical,
            "Outbox provider processors must enforce Stripe livemode/account/amount_received and Bolt completed/currency/amount validation",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("usecases/stripe_connect/mod.rs")
        && prod.contains(".mark_completed(")
        && !prod.contains("eq_ignore_ascii_case(\"succeeded\")")
    {
        findings.push(make_finding(
            "PAYMENT-INTENT-TERMINAL-001",
            Severity::Critical,
            "Stripe Connect payment execution must only mark_completed when PaymentIntent status == 'succeeded'",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("routes/webhooks/bolt.rs")
        && (!prod.contains("ok_or(\"bolt_transaction_not_completed\")")
            || !prod.contains("ok_or(\"bolt_currency_mismatch\")"))
    {
        findings.push(make_finding(
            "PAYMENT-INTENT-TERMINAL-001",
            Severity::Critical,
            "Bolt validate_bolt_settlement_payload must fail closed when status or currency is missing",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("data_plane/olap_leaf.rs")
        && (!prod.contains("split_olap_dp_epsilons")
            || prod.contains("let max_var = sensitivity * sensitivity;"))
    {
        findings.push(make_finding(
            "DP-SPLIT-CONSERVATION-001",
            Severity::Critical,
            "olap_leaf.rs must use shared split_olap_dp_epsilons and Bessel n/(n-1)*b^2 sample variance clamp",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("data_plane/olap.rs")
        && (!prod.contains("split_olap_dp_epsilons")
            || prod.contains("let eps_thresh = (dp.epsilon * 0.20).max(1e-6);"))
    {
        findings.push(make_finding(
            "DP-SPLIT-CONSERVATION-001",
            Severity::Critical,
            "olap.rs must use split_olap_dp_epsilons to match ledger billing exactly",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("simulator/templates/simulator/index.html")
        && (prod.contains("cdnjs.cloudflare.com")
            || prod.contains("cdn.jsdelivr.net")
            || prod.contains("d3js.org"))
    {
        findings.push(make_finding(
            "SIM-VENDOR-CSP-001",
            Severity::High,
            "Simulator template must consume local /static/js/vendor/ scripts instead of external CDN URLs",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_round11_unified_rules(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("routes/webhooks/handlers.rs") {
        if !prod.contains("VerifyingKey") || !prod.contains("verify_sendgrid_ecdsa_signature") {
            findings.push(make_finding(
                "SENDGRID-ECDSA-P256-001",
                Severity::Critical,
                "SendGrid webhook verification must use ECDSA P-256 SPKI VerifyingKey instead of symmetric HMAC",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("SENDGRID_WEBHOOK_SECRET")
            || !prod.contains("tremendous-webhook-signature")
            || !prod.contains("\"rewards\"")
        {
            findings.push(make_finding(
                "WEBHOOK-SECRET-ISOLATION-001",
                Severity::Critical,
                "Webhook handlers must isolate provider secrets and enforce Tremendous-Webhook-Signature + plural rewards + 500 retry semantics",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("routes/webhooks/entra.rs")
        && (prod.contains("VERIFIED_ID_CALLBACK_API_KEY")
            || !prod.contains("fc-entra-idempotency-v2:"))
    {
        findings.push(make_finding(
            "ENTRA-BATCH-OUTBOX-001",
            Severity::Critical,
            "Entra webhook must isolate ENTRA_WEBHOOK_SECRET and hash all batch items in compute_entra_event_id",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("jobs/webhook_processor.rs") && !prod.contains("\"entra\"") {
        findings.push(make_finding(
            "ENTRA-BATCH-OUTBOX-001",
            Severity::Critical,
            "Scheduler webhook_processor must dispatch 'entra' outbox events",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("jobs/webhook_processor_providers.rs")
        && !prod.contains("process_entra_event")
    {
        findings.push(make_finding(
            "ENTRA-BATCH-OUTBOX-001",
            Severity::Critical,
            "Scheduler webhook_processor_providers must implement process_entra_event session/API-key revocation",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("data_plane/olap_leaf.rs")
        && (!prod.contains("clamp(-sensitivity, sensitivity)")
            || !prod.contains("compute_dp_reduction_with_k"))
    {
        findings.push(make_finding(
            "DP-K-FLOOR-PROJECTION-001",
            Severity::Critical,
            "olap_leaf.rs must clamp dp_reduce_avg to [-sensitivity, sensitivity] and enforce k >= 5 floor when enforce_k_anonymity is enabled",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("data_plane/olap.rs")
        && (!prod.contains("compute_root_reduction") || !prod.contains("self.enforce_k_anonymity"))
    {
        findings.push(make_finding(
            "DP-K-FLOOR-PROJECTION-001",
            Severity::Critical,
            "olap.rs must pass enforce_k_anonymity into compute_root_reduction",
            file.to_path_buf(),
            1,
        ));
    }
}

    check_round11_unified_rules(file, rel_str, &prod, findings);
}
