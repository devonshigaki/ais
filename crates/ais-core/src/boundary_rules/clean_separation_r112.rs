use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn check_round112_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/autoresearch-harness/") || ctx.norm.contains("xtask/") {
        return;
    }
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_core = ctx.pallets.contains(&PalletKind::Core);
    if !is_fc && !is_core {
        return;
    }

    if (ctx.norm.ends_with("/Cargo.toml") || ctx.norm == "Cargo.toml")
        && (ctx.norm.contains("crates/sim-")
            || ctx.norm.contains("crates/testnet-agent-bridge/")
            || ctx.norm.contains("crates/ais-"))
    {
        check_foundation_cargo_branding(ctx, findings);
        return;
    }
    if is_fc && ctx.norm.ends_with("scripts/sync-foundations.sh") {
        check_sync_foundations_sim_manifest_parity(ctx, findings);
        return;
    }

    if !is_fc || ctx.norm.contains("crates/ais-core/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_gdpr_atomic_fk_and_pseudonym_cert(ctx, prod, findings);
    check_auth_shredded_jwt_and_clear_site_data(ctx, prod, findings);
    check_biostat_docas_and_category_precedence(ctx, prod, findings);
    check_hotpath_strict_ddl_and_optimistic_reads(ctx, prod, findings);
}

fn check_foundation_cargo_branding(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains("FreshCredit") {
        findings.push(make_finding(
            "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001",
            Severity::High,
            "Synced foundation Cargo.toml manifest must not contain commercial 'FreshCredit' branding",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_sync_foundations_sim_manifest_parity(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains("cleanly extracted standalone repository") {
        return;
    }
    if ctx.raw.contains("verify_ais_source_parity()")
        && (!ctx.raw.contains("sim-core/Cargo.toml")
            || !ctx.raw.contains("testnet-agent-bridge/Cargo.toml"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001",
            Severity::High,
            "sync-foundations.sh must verify Cargo.toml dependency/branding parity across all sim-* and testnet-agent-bridge manifests",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_gdpr_atomic_fk_and_pseudonym_cert(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("SHARED_USER_ERASE_SQL") {
        let missing = [
            "user_offer_engagements",
            "apple_music_profiles",
            "p2p_signaling_sessions",
            "chat_sessions",
            "data_exports",
            "scim_users",
        ]
        .iter()
        .any(|t| !prod.contains(t));
        let offer_before_ucp = prod
            .find("user_offer_engagements")
            .zip(prod.find("ucp_orders"))
            .is_some_and(|(a, b)| a < b);
        let atomic_tx = extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "purge_shared_user_tables_ssot",
        )
        .into_iter()
        .all(|fn_body| {
            fn_body.contains("TransactionBehavior::Immediate")
                && fn_body.contains(".commit().await")
                && fn_body.contains("tx.execute(")
                && !fn_body.contains("if false")
        });
        if missing || !offer_before_ucp || !atomic_tx {
            findings.push(make_finding(
                "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001",
                Severity::Critical,
                "SHARED_USER_ERASE_SQL must purge offer_engagements before ucp_orders, cover apple_music/p2p/chat/exports/scim_users, and execute inside TransactionBehavior::Immediate",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if !prod.contains("\"all_user_data\"") {
        return;
    }
    for (fn_name, _) in iter_rust_fn_spans(prod) {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("\"all_user_data\"")
                && (fn_body.contains("insert_deletion_certificate")
                    || fn_body.contains("INSERT INTO deletion_certificates"))
                && (!fn_body.contains("dp_erased_pseudonym")
                    || fn_body.contains("user_id: user_id.to_string()"))
            {
                findings.push(make_finding(
                    "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001",
                    Severity::Critical,
                    format!("{fn_name} must pseudonymize deletion_certificates.user_id via dp_erased_pseudonym on full GDPR erasure"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
fn check_auth_shredded_jwt_and_clear_site_data(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("KEY_VERSION_SHREDDED")
        && !prod.contains("validate_token_full(")
        && !prod.contains("execute_api_gdpr_erasure")
        && !prod.contains("execute_full_account_deletion")
    {
        return;
    }
    for (fn_name, _) in iter_rust_fn_spans(prod) {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            let is_shred_probe = fn_body.contains("KEY_VERSION_SHREDDED")
                && fn_body.contains("wrapped_dek")
                && !fn_body.contains("INSERT INTO user_vault_keys")
                && !fn_body.contains("unwrap_dek_for_user");
            if is_shred_probe && fn_body.contains("ensure_vault_keys_schema(") {
                findings.push(make_finding(
                    "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
                    Severity::Critical,
                    format!("{fn_name} must query user_vault_keys directly without per-call ensure_vault_keys_schema PRAGMA overhead"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            let is_jwt_middleware = fn_body.contains("validate_token_full(")
                && (fn_body.contains("Next")
                    || fn_body.contains("FromRequestParts")
                    || fn_body.contains("axum::extract::Request"));
            if is_jwt_middleware && !fn_body.contains("is_user_vault_shredded") {
                findings.push(make_finding(
                    "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
                    Severity::Critical,
                    format!("{fn_name} validates stateless JWTs without checking is_user_vault_shredded* revocation"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            if fn_body.contains("execute_api_gdpr_erasure")
                && fn_body.contains("remove_item")
                && !fn_body.contains("vault_credentials")
            {
                findings.push(make_finding(
                    "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
                    Severity::Critical,
                    format!("{fn_name} must also revoke vault_credentials-stored Plaid tokens before API GDPR erasure shreds the DEK"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            if fn_body.contains("execute_full_account_deletion")
                && fn_body.contains("build_cleared_auth_cookies_headers")
            {
                let low = fn_body.to_ascii_lowercase();
                if !low.contains("clear-site-data")
                    || !low.contains("cookies")
                    || !low.contains("storage")
                {
                    findings.push(make_finding(
                        "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
                        Severity::Critical,
                        format!("{fn_name} must emit Clear-Site-Data: \"cookies\", \"storage\" to wipe browser OPFS/IndexedDB storage on account deletion"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}

fn check_biostat_docas_and_category_precedence(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("docas_expectation_validation(")
        && !prod.contains("personal_finance_category_primary")
    {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let c = compact_ws(body);
        if c.contains("docas_expectation_validation(")
            && c.contains("fit_lambda(")
            && c.contains("prior_psi_trust")
            && !c.contains("docas_ewma_expected_psi")
        {
            findings.push(make_finding(
                "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001",
                Severity::High,
                format!("{fn_name} cancels psi_now identically in fit_lambda when expectation equals prior_psi_trust; use multi-window docas_ewma_expected_psi"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if c.contains("personal_finance_category_primary") && c.contains("pfc.or(desc).or(cat)") {
            findings.push(make_finding(
                "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001",
                Severity::High,
                format!("{fn_name} shadows structured category with raw description (use pfc.or(cat).or(desc))"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_hotpath_strict_ddl_and_optimistic_reads(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("gtt_") {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let c = compact_ws(body);
        if (c.contains("gtt_fin_estimator_state(") || c.contains("gtt_physio_estimator_state("))
            && c.contains("CREATETABLEIFNOTEXISTS")
            && (!body.contains(") STRICT") || c.contains("let_=conn.execute(\"CREATETABLE"))
        {
            findings.push(make_finding(
                "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
                Severity::High,
                format!(
                    "{fn_name} creates gtt_*_estimator_state without STRICT or swallows DDL error"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        let is_gtt_read = (c.contains("FROMgtt_user_baseline")
            || c.contains("FROMgtt_composite_index"))
            && c.contains("conn.query(");
        if is_gtt_read
            && !c.contains("nosuchcolumn")
            && (c.contains("ensure_composite_index_mnar_columns(conn)")
                || c.contains("ensure_columns(conn,\"gtt_user_baseline\""))
        {
            findings.push(make_finding(
                "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
                Severity::High,
                format!("{fn_name} runs unconditional PRAGMA/ensure_columns DDL on every GTT read; use optimistic zero-DDL SELECT with 'no such column' fallback"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
