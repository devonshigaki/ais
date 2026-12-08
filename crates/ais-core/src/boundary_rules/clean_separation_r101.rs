use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

struct R99Rule {
    fn_name: &'static str,
    rule_code: &'static str,
    severity: Severity,
    message: &'static str,
    all_of: &'static [&'static str],
    any_of: &'static [&'static str],
    none_of: &'static [&'static str],
}

const R99_RULES: &[R99Rule] = &[
    R99Rule {
        fn_name: "handle_plaid_webhook",
        rule_code: "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        severity: Severity::Critical,
        message: "handle_plaid_webhook must derive per-delivery idempotency from verified Plaid-Verification JWT",
        all_of: &[],
        any_of: &["derive_plaid_delivery_id", "plaid:jwt:"],
        none_of: &[],
    },
    R99Rule {
        fn_name: "handle_kyc_webhook",
        rule_code: "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        severity: Severity::Critical,
        message: "handle_kyc_webhook must deduplicate via Plaid-Verification JWT digest in webhook_repo",
        all_of: &["store_webhook_event"],
        any_of: &["derive_plaid_delivery_id", "derive_api_kyc_delivery_id"],
        none_of: &[],
    },
    R99Rule {
        fn_name: "spawn_plaid_webhook_action",
        rule_code: "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        severity: Severity::Critical,
        message: "spawn_plaid_webhook_action must handle USER_PERMISSION_REVOKED, USER_ACCOUNT_REVOKED, and PENDING_DISCONNECT",
        all_of: &["USER_PERMISSION_REVOKED", "USER_ACCOUNT_REVOKED", "PENDING_DISCONNECT"],
        any_of: &[],
        none_of: &[],
    },
    R99Rule {
        fn_name: "spawn_plaid_item_webhook_action",
        rule_code: "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        severity: Severity::Critical,
        message: "spawn_plaid_item_webhook_action must purge revoked items and unlink revoked accounts",
        all_of: &["revoke_plaid_items_and_purge", "remove_account_from_plaid_items"],
        any_of: &[],
        none_of: &[],
    },
    R99Rule {
        fn_name: "sync_item_transactions",
        rule_code: "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        severity: Severity::Critical,
        message: "sync_item_transactions must serialize per-item sync under a fenced Consistency lease",
        all_of: &["claim_lease", "validate_fencing", "release_fenced_lease"],
        any_of: &[],
        none_of: &[],
    },
    R99Rule {
        fn_name: "store_oauth_payload",
        rule_code: "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        severity: Severity::Critical,
        message: "store_oauth_payload must wrap staged_oauth_payloads under shreddable per-user vault keys",
        all_of: &["encrypt_vault_credential_token"],
        any_of: &[],
        none_of: &["encrypt_pii_to_string_with_entity_aad"],
    },
    R99Rule {
        fn_name: "execute_gdpr_user_erasure",
        rule_code: "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        severity: Severity::Critical,
        message: "execute_gdpr_user_erasure must shred user_vault_keys and purge staged_oauth_payloads, account_encryption_keys, connection_sync_state, generated_reports, and report_shares",
        all_of: &["shred_user_vault_key", "staged_oauth_payloads", "account_encryption_keys", "connection_sync_state", "generated_reports", "report_shares"],
        any_of: &[],
        none_of: &[],
    },
    R99Rule {
        fn_name: "settings_delete",
        rule_code: "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        severity: Severity::Critical,
        message: "POST /consumer/settings/delete must execute real GDPR erasure instead of coming_soon=delete",
        all_of: &[],
        any_of: &["execute_full_account_deletion", "execute_gdpr_user_erasure"],
        none_of: &["coming_soon=delete"],
    },
    R99Rule {
        fn_name: "build_gtt_snapshot_bundle",
        rule_code: "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001",
        severity: Severity::High,
        message: "build_gtt_snapshot_bundle must renormalize psi_trust over observed modalities and apply to_shrunk_baseline",
        all_of: &["compute_snapshot_for_user_observed", "to_shrunk_baseline"],
        any_of: &[],
        none_of: &["PhysioWindow::population_neutral", "LingWindow::population_neutral"],
    },
    R99Rule {
        fn_name: "lookup_physiological_coupling",
        rule_code: "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001",
        severity: Severity::High,
        message: "lookup_physiological_coupling must derive UTC bounds and causal glucose selection via parse_utc_epoch_secs",
        all_of: &["parse_utc_epoch_secs"],
        any_of: &[],
        none_of: &["normalize_ts_key(ts)>norm_target"],
    },
];

fn matches_r99_rule(c: &str, rule: &R99Rule) -> bool {
    let all_ok = rule.all_of.iter().all(|tok| c.contains(tok));
    let any_ok = rule.any_of.is_empty() || rule.any_of.iter().any(|tok| c.contains(tok));
    let none_ok = rule.none_of.iter().all(|tok| !c.contains(tok));
    [all_ok, any_ok, none_ok]
        .into_iter()
        .all(std::convert::identity)
}

pub(super) fn check_round101_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let skip = [
        !ctx.pallets.contains(&PalletKind::FreshCredit),
        ctx.norm.contains("crates/ais-core/"),
        ctx.norm.contains("crates/autoresearch-harness/"),
        ctx.norm.contains("xtask/"),
    ]
    .into_iter()
    .any(std::convert::identity);
    if skip {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    for rule in R99_RULES {
        let violated = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, rule.fn_name)
            .into_iter()
            .any(|fn_body| !matches_r99_rule(&compact_ws(&fn_body), rule));
        if violated {
            findings.push(make_finding(
                rule.rule_code,
                rule.severity,
                rule.message,
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
