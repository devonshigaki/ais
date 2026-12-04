use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_containing, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round25_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs")
        || rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_x402_multi_alias_nullifier_atomic(file, &prod, findings);
    check_ab_control_case_and_holm(file, &prod, findings);
    check_x402_db_err_redact(file, &prod, findings);
}

fn check_x402_multi_alias_nullifier_atomic(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "replay_key") {
        if (fn_body.contains("Self::Arc")
            || fn_body.contains("Self::Substrate")
            || fn_body.contains("tx_hash"))
            && !fn_body.contains("to_ascii_lowercase")
        {
            findings.push(make_finding(
                "X402-MULTI-ALIAS-NULLIFIER-ATOMIC-001",
                Severity::Critical,
                "PaymentProof::replay_key must lowercase Arc/Substrate hex tx_hash to prevent case-variant replays",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_containing(prod, "crypto_payments") {
        let missing_case_norm = (fn_body.contains("WHERE tx_hash = ?")
            || fn_body.contains("OR tx_hash = ?"))
            && !fn_body.contains("LOWER(tx_hash)");
        let bool_check_only = fn_body.contains("fn has_owned_payment_proof");
        if missing_case_norm || bool_check_only {
            findings.push(make_finding(
                "X402-MULTI-ALIAS-NULLIFIER-ATOMIC-001",
                Severity::Critical,
                "x402 crypto_payments verification must resolve all canonical nullifiers (id + LOWER(tx_hash))",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "verify_and_consume_x402_proof",
        "verify_and_consume_x402_with_integration_receipt",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("self.conn()")
                || !fn_body.contains("TransactionBehavior::Immediate")
            {
                findings.push(make_finding(
                    "X402-MULTI-ALIAS-NULLIFIER-ATOMIC-001",
                    Severity::Critical,
                    "x402 verification must use hardened_conn() inside TransactionBehavior::Immediate",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "configure_service_integration") {
        if fn_body.contains("record_service_integration") && fn_body.contains(".ok()") {
            findings.push(make_finding(
                "X402-MULTI-ALIAS-NULLIFIER-ATOMIC-001",
                Severity::Critical,
                "configure_service_integration must atomically persist audit receipt in the x402 transaction",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_ab_control_case_and_holm(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let ab_fns = [
        "validate_ab_test_config",
        "active_treatment_arms",
        "find_sequential_winner_with_allocations",
        "find_significant_winner_with_allocations",
        "get_test_results",
        "conclude_test_with_config",
        "conclude_test_fixed_horizon",
        "conclude_test_sequential_with_rows",
        "conclude_test_with_allocations",
        "can_conclude_with_threshold",
        "summarize_ab_test_rows",
    ];
    for fn_name in ab_fns {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let raw_case_cmp = fn_body.contains(".variant == \"control\"")
                || fn_body.contains(".variant != \"control\"")
                || fn_body.contains(".name == \"control\"")
                || fn_body.contains(".name != \"control\"");
            let missing_holm = (fn_name == "get_test_results"
                || fn_name == "summarize_ab_test_rows")
                && fn_body.contains("msprt_always_valid_p_value")
                && !fn_body.contains("holm_adjust_p_values");
            if raw_case_cmp || missing_holm {
                findings.push(make_finding(
                    "STAT-AB-CONTROL-CASE-AND-HOLM-001",
                    Severity::High,
                    "A/B test analyzers must match 'control' case-insensitively and apply holm_adjust_p_values",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_x402_db_err_redact(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "verify_and_consume_x402_proof",
        "verify_and_consume_x402_with_integration_receipt",
        "claim_proof_single_use_tx",
        "resolve_owned_payment_nullifiers_tx",
        "is_nullifier_consumed_on_web_legacy",
        "is_nullifier_consumed_in_sibling_tx",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("\"database_error\"")
                && fn_body.contains("format!(")
                && (fn_body.contains("{e}") || fn_body.contains("{err}"))
            {
                findings.push(make_finding(
                    "SEC-X402-DB-ERR-REDACT-001",
                    Severity::High,
                    "x402 database error responses must redact raw SQLite error strings",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
