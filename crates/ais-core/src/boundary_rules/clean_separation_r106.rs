use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

struct R106Rule {
    fn_name: &'static str,
    rule_code: &'static str,
    severity: Severity,
    message: &'static str,
    when_any: &'static [&'static str],
    all_of: &'static [&'static str],
    any_of: &'static [&'static str],
    none_of: &'static [&'static str],
}

const R106_RULES: &[R106Rule] = &[
    R106Rule {
        fn_name: "purge_user_staging_data",
        rule_code: "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        severity: Severity::Critical,
        message: "purge_user_staging_data must use static STAGING_USER_SCOPED_DELETE_SQL allowlist without dynamic format! SQL interpolation",
        when_any: &[],
        all_of: &["STAGING_USER_SCOPED_DELETE_SQL", "staging_reports"],
        any_of: &[],
        none_of: &["format!(\"DELETEFROM"],
    },
    R106Rule {
        fn_name: "execute_full_account_deletion",
        rule_code: "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        severity: Severity::Critical,
        message: "execute_full_account_deletion must purge user rows from StagingClient via purge_user_staging_data",
        when_any: &["execute_gdpr_user_erasure"],
        all_of: &["purge_user_staging_data"],
        any_of: &[],
        none_of: &[],
    },
    R106Rule {
        fn_name: "execute_api_gdpr_erasure",
        rule_code: "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        severity: Severity::Critical,
        message: "execute_api_gdpr_erasure must invoke purge_shared_user_tables_ssot and purge_user_staging_data",
        when_any: &["shred_user_vault_key"],
        all_of: &["purge_shared_user_tables_ssot", "purge_user_staging_data"],
        any_of: &[],
        none_of: &[],
    },
    R106Rule {
        fn_name: "delete_database_named",
        rule_code: "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        severity: Severity::Critical,
        message: "delete_database_named must fail closed when external Turso /auth/rotate fails (non-404)",
        when_any: &["invalidate_database_tokens", "/auth/rotate"],
        all_of: &[],
        any_of: &["invalidate_database_tokens(db_name).await?", "rotate_resp.status()"],
        none_of: &["let_=self.client.post(&rotate_url)", "Turso token rotation before DB delete failed"],
    },
    R106Rule {
        fn_name: "plaid_transaction_to_domain_json",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "plaid_transaction_to_domain_json must propagate Plaid pending boolean into domain Transaction",
        when_any: &["Transaction{"],
        all_of: &["pending:"],
        any_of: &["tx.get(\"pending\")"],
        none_of: &[],
    },
    R106Rule {
        fn_name: "from_transactions_and_balances",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "FinWindow::from_transactions_and_balances must exclude unsettled pending authorizations (!t.pending)",
        when_any: &["cashflow_window", "spending_entropy"],
        all_of: &["!t.pending"],
        any_of: &[],
        none_of: &[],
    },
    R106Rule {
        fn_name: "with_personal_baselines_scaled",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "with_personal_baselines_scaled must jointly check sws_ratio_baseline.is_finite() under RatioScale::Auto",
        when_any: &["RatioScale::Auto"],
        all_of: &["sws_ratio_baseline.is_finite()"],
        any_of: &[],
        none_of: &[],
    },
    R106Rule {
        fn_name: "infer_tuple_scale",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "infer_tuple_scale must jointly check raw_sws under RatioScale::Auto when sleep_eff is NaN",
        when_any: &["RatioScale::Auto"],
        all_of: &["raw_sws"],
        any_of: &[],
        none_of: &[],
    },
    R106Rule {
        fn_name: "load_entropy_context",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "load_entropy_context must not mix delta_h first differences into level H_t history or inject synthetic shannon_entropy pseudo-counts",
        when_any: &["recent_fin_entropies", "recent_composite_rows"],
        all_of: &[],
        any_of: &[],
        none_of: &["s.delta_h", "shannon_entropy(&["],
    },
    R106Rule {
        fn_name: "sync_item_transactions_leased",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "sync_item_transactions_leased must forward page.modified alongside page.added into maybe_record_pilot_trust_ledger_conn",
        when_any: &["maybe_record_pilot_trust_ledger_conn", "maybe_record_pilot_trust_ledger_with_service"],
        all_of: &["page.added"],
        any_of: &["chain(page.modified", "extend(page.modified"],
        none_of: &["maybe_record_pilot_trust_ledger_conn(&shared_conn,vault,user_id,&page.added,"],
    },
    R106Rule {
        fn_name: "record_sync_ledger_and_state",
        rule_code: "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        severity: Severity::High,
        message: "record_sync_ledger_and_state must forward page.modified alongside page.added into trust ledger recording",
        when_any: &["maybe_record_pilot_trust_ledger_with_service"],
        all_of: &["page.added"],
        any_of: &["chain(page.modified", "extend(page.modified"],
        none_of: &[],
    },
];

fn matches_r106_rule(c: &str, rule: &R106Rule) -> bool {
    let all_ok = rule.all_of.iter().all(|tok| c.contains(tok));
    let any_ok = rule.any_of.is_empty() || rule.any_of.iter().any(|tok| c.contains(tok));
    let none_ok = rule.none_of.iter().all(|tok| !c.contains(tok));
    [all_ok, any_ok, none_ok]
        .into_iter()
        .all(std::convert::identity)
}

pub(super) fn check_round106_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || !(ctx.pallets.contains(&PalletKind::FreshCredit)
            || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    for rule in R106_RULES {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, rule.fn_name) {
            let c = compact_ws(&fn_body);
            let gate_ok = rule.when_any.is_empty()
                || rule.when_any.iter().any(|w| c.contains(&compact_ws(w)));
            if gate_ok && !matches_r106_rule(&c, rule) {
                findings.push(make_finding(
                    rule.rule_code,
                    rule.severity,
                    rule.message,
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
