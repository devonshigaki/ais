use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

struct R103Rule {
    fn_name: &'static str,
    rule_code: &'static str,
    severity: Severity,
    message: &'static str,
    when_any: &'static [&'static str],
    all_of: &'static [&'static str],
    any_of: &'static [&'static str],
    none_of: &'static [&'static str],
}

const R103_RULES: &[R103Rule] = &[
    R103Rule {
        fn_name: "resolve_access_token",
        rule_code: "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        severity: Severity::Critical,
        message: "resolve_access_token must resolve Plaid tokens strictly from server-side plaid_tokens storage for authenticated_user_id without query_token overrides",
        when_any: &[],
        all_of: &["plaid_tokens.get_access_token"],
        any_of: &[],
        none_of: &["query_token", "query.access_token"],
    },
    R103Rule {
        fn_name: "get_income",
        rule_code: "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        severity: Severity::Critical,
        message: "API get_income handler must resolve user_token server-side via resolve_plaid_user_token instead of query.user_token",
        when_any: &["AuthExtractor", "IncomeQuery"],
        all_of: &["resolve_plaid_user_token"],
        any_of: &[],
        none_of: &["query.user_token"],
    },
    R103Rule {
        fn_name: "get_employment",
        rule_code: "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        severity: Severity::Critical,
        message: "API get_employment handler must resolve user_token server-side via resolve_plaid_user_token instead of query.user_token",
        when_any: &["AuthExtractor", "EmploymentQuery"],
        all_of: &["resolve_plaid_user_token"],
        any_of: &[],
        none_of: &["query.user_token"],
    },
    R103Rule {
        fn_name: "create_user_token",
        rule_code: "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        severity: Severity::Critical,
        message: "Plaid create_user_token must fail closed outside sandbox instead of submitting synthetic FCRA identity PII",
        when_any: &["/user/create", "consumer_report_user_identity"],
        all_of: &["self.environment!=\"sandbox\""],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "delete_database_named",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "delete_database_named must delete internal sqld /v1/namespaces/{db} and rotate external Turso DB auth tokens before deletion",
        when_any: &[],
        all_of: &["/v1/namespaces/"],
        any_of: &["is_internal_cluster", "is_internal"],
        none_of: &[],
    },
    R103Rule {
        fn_name: "delete_database_named",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "delete_database_named must rotate Turso Cloud database auth tokens (/auth/rotate) before issuing database DELETE",
        when_any: &[],
        all_of: &[],
        any_of: &["invalidate_database_tokens", "/auth/rotate"],
        none_of: &[],
    },
    R103Rule {
        fn_name: "evict_user_cache",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "evict_user_cache must invalidate CachedConnectionFactory handles alongside vault_info_cache",
        when_any: &[],
        all_of: &["connection_factory.invalidate("],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "execute_full_account_deletion",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "execute_full_account_deletion must collect and delete ephemeral share-* databases before purging report_shares",
        when_any: &[],
        all_of: &["collect_user_share_db_names", "delete_named_cloud_database"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "execute_gdpr_user_erasure",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "execute_gdpr_user_erasure must pseudonymize DP ledgers and purge kilt_dids",
        when_any: &[],
        all_of: &["pseudonymize_erased_subject_dp_ledgers", "kilt_dids"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "delete_account",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "API DELETE /v1/account handler must delegate erasure to execute_api_gdpr_erasure",
        when_any: &["AuthExtractor"],
        all_of: &["execute_api_gdpr_erasure"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "execute_api_gdpr_erasure",
        rule_code: "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        severity: Severity::Critical,
        message: "execute_api_gdpr_erasure must pseudonymize DP ledgers, shred user_vault_keys, and delete the user vault DB",
        when_any: &[],
        all_of: &[
            "pseudonymize_erased_subject_dp_ledgers",
            "shred_user_vault_key",
            "delete_user_database",
        ],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "persist_physio_if_present",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "persist_physio_if_present must gate insert_physio and update_baseline_with_window on physio_is_fresh to prevent pseudo-replication",
        when_any: &[],
        all_of: &["physio_is_fresh"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "insert_composite",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "insert_composite must persist observed_mask, psi_trust_lower, and psi_trust_upper",
        when_any: &["gtt_composite_index"],
        all_of: &["observed_mask", "psi_trust_lower", "psi_trust_upper"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "recent_composite_rows",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "recent_composite_rows must restore observed_mask, psi_trust_lower, and psi_trust_upper",
        when_any: &["gtt_composite_index"],
        all_of: &["observed_mask", "psi_trust_lower", "psi_trust_upper"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "finalize_snapshot_dynamics",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "finalize_snapshot_dynamics must compute longitudinal delta_s via observed_intersection_delta_and_divergence",
        when_any: &[],
        all_of: &["observed_intersection_delta_and_divergence"],
        any_of: &[],
        none_of: &["snapshot.psi_trust-prior"],
    },
    R103Rule {
        fn_name: "upsert_vault_transaction",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "upsert_vault_transaction must evict superseded pending_transaction_id rows on settlement",
        when_any: &[],
        all_of: &["pending_transaction_id", "DELETEFROMtransactions"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "batch_delete_vault_transactions_by_plaid_id",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "batch_delete_vault_transactions_by_plaid_id must execute user-scoped DELETE FROM transactions WHERE user_id = ?1 AND plaid_transaction_id IN (...)",
        when_any: &[],
        all_of: &["DELETEFROMtransactions", "plaid_transaction_id"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "insert_trust_ledger_entry",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "insert_trust_ledger_entry must exclude pending authorizations (if txn.pending) and evict superseded pending_transaction_id entries",
        when_any: &[],
        all_of: &["iftxn.pending{", "pending_transaction_id"],
        any_of: &[],
        none_of: &[],
    },
    R103Rule {
        fn_name: "record_trust_ledger_events_ready",
        rule_code: "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        severity: Severity::High,
        message: "record_trust_ledger_events_ready must exclude pending authorizations (!txn.pending) and batch-evict superseded pending_transaction_id entries",
        when_any: &[],
        all_of: &["!txn.pending", "batch_evict_pending_trust_ledger_entries"],
        any_of: &[],
        none_of: &[],
    },
];

fn matches_r103_rule(c: &str, rule: &R103Rule) -> bool {
    let all_ok = rule.all_of.iter().all(|tok| c.contains(tok));
    let any_ok = rule.any_of.is_empty() || rule.any_of.iter().any(|tok| c.contains(tok));
    let none_ok = rule.none_of.iter().all(|tok| !c.contains(tok));
    all_ok && any_ok && none_ok
}

fn check_hygiene_config_r103(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm == ".githooks/pre-commit"
        && ctx.raw.contains("xtask")
        && (!ctx.raw.contains("cargo clippy") || !ctx.raw.contains("-D warnings"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            Severity::High,
            ".githooks/pre-commit must enforce `cargo clippy --workspace --all-targets -- -D warnings`",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm == ".gitignore" && ctx.raw.contains("**/credentials/") {
        let stale = ["apps/app/", "apps/native/", "apps/blockchain/", "apps/cal/"];
        let has_stale = stale.iter().any(|s| ctx.raw.contains(s));
        let has_guards = [
            "!apps/**/src/**",
            "!crates/**/src/**",
            "!packages/**/src/**",
            "!apps/**/templates/**",
        ]
        .iter()
        .all(|g| ctx.raw.contains(g));
        if has_stale || !has_guards {
            findings.push(make_finding(
                "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
                Severity::High,
                ".gitignore must not carry stale pre-monorepo paths and must protect apps/crates/packages src & template trees",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if ctx.norm == "workspace-hack/Cargo.toml"
        && ctx
            .raw
            .contains("https://github.com/FreshCredit/fresh-protocol")
        && (ctx.raw.contains("tag = \"v0.1.3\"")
            || ctx.raw.contains("tag = \"v0.1.4\"")
            || ctx.raw.contains("tag = \"v0.1.5\""))
    {
        findings.push(make_finding(
            "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            Severity::High,
            "workspace-hack/Cargo.toml fresh-protocol tag must match workspace Cargo.toml (>= v0.1.6)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_round103_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let skip = !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/");
    if skip {
        return;
    }
    check_hygiene_config_r103(ctx, findings);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    for rule in R103_RULES {
        let violated = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, rule.fn_name)
            .into_iter()
            .any(|fn_body| {
                let c = compact_ws(&fn_body);
                let applies =
                    rule.when_any.is_empty() || rule.when_any.iter().any(|w| c.contains(w));
                applies && !matches_r103_rule(&c, rule)
            });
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
