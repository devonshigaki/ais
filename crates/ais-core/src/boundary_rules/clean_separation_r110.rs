use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn check_round110_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/autoresearch-harness/") || ctx.norm.contains("xtask/") {
        return;
    }
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_core = ctx.pallets.contains(&PalletKind::Core);
    if !is_fc && !is_core {
        return;
    }

    if ctx.norm.ends_with("crates/ais-core/Cargo.toml")
        || ctx.norm.ends_with("crates/ais-cli/Cargo.toml")
    {
        check_ais_cargo_manifest_hygiene(ctx, findings);
        return;
    }
    if is_fc && ctx.norm.ends_with("scripts/sync-foundations.sh") {
        check_sync_foundations_manifest_and_test_iso(ctx, findings);
        return;
    }

    if !is_fc || ctx.norm.contains("crates/ais-core/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_gdpr_fk_safe_and_fail_closed(ctx, prod, findings);
    check_hotpath_uncached_ddl(ctx, prod, findings);
    check_biostat_dimensional_bessel_mm(ctx, prod, findings);
}

fn check_ais_cargo_manifest_hygiene(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let has_brand = ctx.raw.contains("FreshCredit");
    let has_dead_deps = ctx.norm.ends_with("crates/ais-core/Cargo.toml")
        && (ctx.raw.contains("\nchrono ") || ctx.raw.contains("\nthiserror "));
    if has_brand || has_dead_deps {
        findings.push(make_finding(
            "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
            Severity::High,
            "Vendored foundation Cargo.toml carries commercial branding or dead dependencies (chrono/thiserror)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_sync_foundations_manifest_and_test_iso(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let missing_test_excl = ctx.raw.contains("verify_marketing_isolation()")
        && !ctx.raw.contains("--exclude=\"*.test.*\"");
    let missing_manifest_chk =
        ctx.raw.contains("verify_ais_source_parity()") && !ctx.raw.contains("Cargo.toml");
    if missing_test_excl || missing_manifest_chk {
        findings.push(make_finding(
            "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
            Severity::High,
            "sync-foundations.sh must exclude test files in marketing brand scans and verify AIS Cargo.toml dependency/branding parity",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_gdpr_fk_safe_and_fail_closed(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("resolve_identity_pepper") || prod.contains("dp_erased") {
        for (fn_name, body) in iter_rust_fn_spans(prod) {
            let c = compact_ws(body);
            let direct_pepper_fallback = c.contains("resolve_identity_pepper().unwrap_or");
            let dp_pepper_bypass = c.contains("dp_erased")
                && ((c.contains("resolve_identity_pepper") && c.contains("unwrap_or"))
                    || c.contains("hex::encode([0u8;32])"));
            if direct_pepper_fallback || dp_pepper_bypass {
                findings.push(make_finding(
                    "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
                    Severity::Critical,
                    format!("{fn_name} must fail closed on resolve_identity_pepper() and never fall back to a static pepper or all-zero HMAC"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if prod.contains("STAGING_USER_SCOPED_DELETE_SQL") {
        let missing = ["media_processing_staging", "revery_report_staging"]
            .iter()
            .any(|t| !prod.contains(t));
        let swallows =
            !prod.contains("if let Some(msg) = first_err") || !prod.contains("DatabaseError(msg)");
        if missing || swallows {
            findings.push(make_finding(
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
                Severity::Critical,
                "Staging GDPR purge must cover media_processing_staging/revery_report_staging and fail closed on delete errors",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    if prod.contains("SHARED_USER_ERASE_SQL") {
        let required = [
            "revery_consumers",
            "revery_report_staging",
            "user_mfa_secrets",
            "mfa_backup_codes",
            "api_keys",
            "ucp_orders",
            "audit_events",
            "pilot_cloud_sync_consents",
        ];
        let missing = required.iter().any(|t| !prod.contains(t));
        let ignores_err = prod.contains("Optional SSOT GDPR table purge skipped");
        let checks_master = prod.contains("sqlite_master");
        if missing || ignores_err || !checks_master {
            findings.push(make_finding(
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
                Severity::Critical,
                "SHARED_USER_ERASE_SQL must cover revery/MFA/API-key/UCP/audit/consent tables via sqlite_master in FK order and fail closed on SQLite errors",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    check_gdpr_erasure_ordering_and_cache(ctx, prod, findings);
}

fn check_gdpr_erasure_ordering_and_cache(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("purge_user_staging_data") && !prod.contains("purge_shared_user_tables_ssot")
    {
        return;
    }
    for (fn_name, _) in iter_rust_fn_spans(prod) {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("purge_user_staging_data")
                && fn_body.contains("execute_gdpr_user_erasure")
            {
                let cert_pos = fn_body.find("execute_gdpr_user_erasure").unwrap_or(0);
                let staging_pos = fn_body
                    .find("purge_user_staging_data")
                    .unwrap_or(usize::MAX);
                let vault_pos = fn_body
                    .find("delete_remote_erasure_databases(")
                    .or_else(|| fn_body.find("delete_user_cloud_database("))
                    .unwrap_or(usize::MAX);
                let swallows = fn_body.contains("Staging DB GDPR purge skipped/failed")
                    || fn_body.contains("Remote user vault deletion skipped/failed");
                if staging_pos > cert_pos
                    || vault_pos > cert_pos
                    || swallows
                    || !fn_body.contains("evict_dual_estimators")
                {
                    findings.push(make_finding(
                        "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
                        Severity::Critical,
                        format!("{fn_name} must complete staging/vault/estimator eviction fail-closed before issuing GDPR deletion certificate"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
            if fn_body.contains("purge_shared_user_tables_ssot")
                && fn_body.contains("delete_user_database")
                && (fn_body.contains("API erasure: staging DB purge failed")
                    && !fn_body.contains("map_err")
                    || fn_body.contains("API erasure: user vault DB delete failed")
                        && fn_body.contains("tracing::warn!"))
            {
                findings.push(make_finding(
                    "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
                    Severity::Critical,
                    format!("{fn_name} must fail closed on staging/share/vault deletion errors instead of warning"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
fn check_hotpath_uncached_ddl(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !prod.contains("connect_shared_hardened") && !prod.contains("process_trust_ledger_events") {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let is_state_hotpath = body.contains("state: &AppState")
            && (body.contains("connect_shared_hardened")
                || body.contains("shared_conn: &libsql::Connection"));
        let calls_bare_ensure = [
            "ensure_sync_table(",
            "ensure_staged_oauth_schema(",
            "ensure_settlement_saga_schema(",
        ]
        .iter()
        .any(|c| body.contains(c));
        if is_state_hotpath && calls_bare_ensure && !body.contains("_once") {
            findings.push(make_finding(
                "HOTPATH-UNCACHED-DDL-001",
                Severity::High,
                format!("{fn_name} invokes uncached shared-DB DDL on every hot-path request; gate behind *_once on UserDatabaseService"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if body.contains("user_db_service: &")
            && body.contains("process_trust_ledger_events(")
            && !body.contains("schema_readiness")
        {
            findings.push(make_finding(
                "HOTPATH-UNCACHED-DDL-001",
                Severity::High,
                format!("{fn_name} must gate vault trust-ledger DDL behind UserDatabaseService::schema_readiness"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_biostat_dimensional_bessel_mm(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("entropy_history")
        && !prod.contains("history.len()")
        && !prod.contains("population.len()")
        && !prod.contains("personal_finance_category_primary")
    {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let c = compact_ws(body);
        if (c.contains("entropy_history") || c.contains("_entropy_history"))
            && c.contains("psi_trust")
            && c.contains("=>entropy_history")
        {
            findings.push(make_finding(
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
                Severity::High,
                format!("{fn_name} must not mix Shannon entropy bits into DOCAS ψ_trust history"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if c.contains(".powi(2)).sum::<f64>()/history.len()")
            || c.contains(".powi(2)).sum::<f64>()/population.len()")
        {
            findings.push(make_finding(
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
                Severity::High,
                format!(
                    "{fn_name} must apply Bessel (N - 1) sample variance rather than biased 1/N"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if c.contains("personal_finance_category_primary")
            && c.contains("is_outflow(")
            && !c.contains("merchant_diversity")
            && (!c.contains("shannon_entropy_mm(") || c.contains("iftx.description.is_empty()"))
        {
            findings.push(make_finding(
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
                Severity::High,
                format!("{fn_name} must prefer personal_finance_category_primary over raw description and use bounded Miller–Madow shannon_entropy_mm"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
