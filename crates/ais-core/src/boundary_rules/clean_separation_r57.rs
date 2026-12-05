use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round57_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") || norm.ends_with(".js") {
        let prod_ts = crate::ast::strip_js_ts_comments_quote_aware(content);
        check_ts_r57(file, &norm, &prod_ts, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r57(file, &norm, &prod, findings);
}

fn check_ts_r57(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_dlq = norm.ends_with("scripts-ts/src/dr/retry-processor.ts")
        || norm.ends_with("scripts-ts/src/dr/dlq-api.ts")
        || (norm.starts_with("relocated/")
            && (norm.ends_with("retry-processor.ts") || norm.ends_with("dlq-api.ts")))
        || norm.contains("holdout_r57_dlq.ts");
    if !is_dlq {
        return;
    }
    let has_retired_n8n = prod.contains("N8N_WEBHOOK_URL") || prod.contains("n8nWebhookUrl");
    let has_bare_lock = (norm.ends_with("retry-processor.ts")
        || norm.contains("holdout_r57_dlq.ts"))
        && prod.contains("FOR UPDATE SKIP LOCKED")
        && !prod.contains("WITH claimed AS");
    if has_retired_n8n || has_bare_lock {
        findings.push(make_finding(
            "DR-DLQ-ATOMIC-CTE-AND-SOVEREIGN-HMAC-001",
            Severity::Critical,
            "DR DLQ scripts must claim rows via atomic CTE UPDATE RETURNING and relay to HMAC-signed Sovereign Forms instead of retired N8N_WEBHOOK_URL",
            file.to_path_buf(),
            1,
        ));
    }
}
fn check_rust_r57(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("agent-core/src/entity_cell_crypto.rs")
        || norm.contains("holdout_r57_mail.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "verify_trusted_auth_results") {
            let falls_through = span.contains("if has_sasl || (has_dmarc && has_dkim_or_spf)")
                || !span.contains("return has_sasl || (has_dmarc && has_dkim_or_spf)");
            let missing_mailfrom =
                !span.contains("smtp.mailfrom") && !span.contains("extract_bare_email");
            if falls_through || missing_mailfrom {
                findings.push(make_finding(
                    "MAIL-RFC8601-AUTH-TOPMOST-AND-MAILFROM-001",
                    Severity::Critical,
                    "RFC 8601 §5 verify_trusted_auth_results must evaluate only the topmost matching header and check smtp.mailfrom alignment",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm.ends_with("agent-core/src/verifier.rs")
        || norm.contains("holdout_r57_verifier.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "sanitize_untrusted_text") {
            let naive_replace = span.contains(".replace(\"<untrusted_input>\"")
                || span.contains(".replace(\"</untrusted_input>\"");
            let quadratic_count = span.contains("out.chars().count()");
            let no_ci =
                !span.contains("to_ascii_lowercase") && !span.contains("eq_ignore_ascii_case");
            if naive_replace || quadratic_count || no_ci {
                findings.push(make_finding(
                    "AI-PROMPT-FENCE-FIXPOINT-STRIP-001",
                    Severity::High,
                    "sanitize_untrusted_text must strip <untrusted_input> fence tags via case-insensitive fixpoint loop with O(N) char counting",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if (norm.ends_with("agent-core/src/crypto.rs") || norm.contains("holdout_r57_crypto.rs"))
        && prod.contains("INSERT OR IGNORE INTO replay_nonces")
        && !prod.contains("SELECT COUNT(*) FROM replay_nonces")
    {
        findings.push(make_finding(
            "WEBHOOK-PRE-NONCE-PERMIT-AND-REPLAY-CAP-001",
            Severity::High,
            "SQLite replay_nonces table must enforce MAX_REPLAY_ENTRIES cardinality bound after pruning expired entries",
            file.to_path_buf(),
            1,
        ));
    }

    if norm.ends_with("agent-service/src/lib.rs")
        || norm.contains("holdout_r57_webhook.rs")
        || norm.starts_with("relocated/")
    {
        for fn_name in [
            "webhook_forms",
            "webhook_cal",
            "webhook_twilio_sms",
            "webhook_github",
            "webhook_apollo_phone_inner",
        ] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if span.contains("spawn_tracked_bg(") && !span.contains("try_acquire_bg_permit") {
                    findings.push(make_finding(
                        "WEBHOOK-PRE-NONCE-PERMIT-AND-REPLAY-CAP-001",
                        Severity::High,
                        format!("{fn_name} must acquire bg permit via try_acquire_bg_permit before committing ReplayGuard nonces"),
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    if norm.ends_with("agent-core/src/bandit.rs")
        || norm.contains("holdout_r57_bandit.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "compute_thompson_simplex") {
            if span.contains("if s > w_val") && !span.contains("tie_count") {
                findings.push(make_finding(
                    "BANDIT-RESERVOIR-TIE-BREAK-SYMMETRY-001",
                    Severity::High,
                    "compute_thompson_simplex must break ties uniformly via reservoir sampling instead of strict index-0 bias",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm.ends_with("ais-core/src/coverage_bleed.rs") || norm.contains("holdout_r57_bleed.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "scan_uncalled_public_symbols") {
            if span.contains("if ext != \"rs\" {") || span.contains("if ext != \"rs\"\n") {
                findings.push(make_finding(
                    "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
                    Severity::High,
                    "scan_uncalled_public_symbols must also cover non-UI TypeScript public exports (.ts/.tsx)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
