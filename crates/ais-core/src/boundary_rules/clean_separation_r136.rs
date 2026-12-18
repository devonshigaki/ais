use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round136_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && ctx.norm.ends_with(".swift") {
        check_native_swift_r136(ctx, findings);
        return;
    }

    if let Some(js) = ctx.js_prod.as_deref() {
        check_js_uri_attr_r136(ctx, js, findings);
        return;
    }

    if (ctx.norm.ends_with(".html") || ctx.norm.ends_with(".htm"))
        && !ctx.norm.contains("/manual-tests/")
    {
        check_js_uri_attr_r136(ctx, ctx.raw, findings);
        return;
    }

    if is_fc
        && (ctx.norm.ends_with("scripts/sync-foundations.sh")
            || ctx.norm.contains("r136/sync-foundations.sh"))
    {
        if ctx.raw.contains("crates/sim-core")
            && !ctx.raw.contains("testnet-agent-bridge")
            && !ctx.raw.contains("cleanly extracted standalone repository")
        {
            findings.push(make_finding(
                "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
                Severity::High,
                "sync-foundations.sh must enforce parity for testnet-agent-bridge alongside simulator crates",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_sqld_hrana_and_gdpr_r136(ctx, prod, findings);
        check_modular_migration_lock_r136(ctx, prod, findings);
    }

    if is_res {
        check_biostat_scale_and_granger_r136(ctx, prod, findings);
    }
}

fn emit_sqld_r136(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, msg: &str) {
    findings.push(make_finding(
        "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
        Severity::Critical,
        msg,
        ctx.file.to_path_buf(),
        1,
    ));
}

fn check_sqld_hrana_and_gdpr_r136(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("data_plane/vault_guard.rs") || ctx.norm.contains("r136/vault_guard.rs") {
        let bad = extract_all_rust_fn_spans(prod, None, "open_remote_connection")
            .into_iter()
            .any(|b| {
                b.contains("Builder::new_remote")
                    && !b.contains("open_remote_libsql_with_namespace")
            });
        if bad {
            emit_sqld_r136(ctx, findings, "EphemeralVaultGuard::open_remote_connection must use open_remote_libsql_with_namespace");
        }
        return;
    }
    if ctx.norm.ends_with("shared-wiring/src/lib.rs")
        || ctx.norm.contains("r136/shared_wiring_lib.rs")
    {
        let bad = extract_all_rust_fn_spans(prod, None, "create_database")
            .into_iter()
            .any(|b| {
                (b.contains("Builder::new_remote")
                    && !b.contains("open_remote_libsql_with_namespace"))
                    || b.contains("Creating database connection to:")
            });
        if bad {
            emit_sqld_r136(ctx, findings, "shared_wiring::create_database must delegate to open_remote_libsql_with_namespace without logging config.url");
        }
        return;
    }
    check_sqld_platform_and_vault_r136(ctx, prod, findings);
}

fn check_sqld_platform_and_vault_r136(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("services/user_database.rs") || ctx.norm.contains("r136/user_database.rs")
    {
        let bad_new = extract_all_rust_fn_spans(prod, None, "new")
            .into_iter()
            .any(|b| b.contains("CachedConnectionFactory::new("));
        let bad_client = extract_all_rust_fn_spans(prod, None, "get_user_cloud_client")
            .into_iter()
            .any(|b| {
                b.contains("open_remote_database(")
                    && !b.contains("open_remote_libsql_with_namespace")
            });
        if bad_new || bad_client {
            emit_sqld_r136(ctx, findings, "UserDatabaseService must configure remote connections via open_remote_libsql_with_namespace");
        }
        return;
    }
    if ctx.norm.ends_with("services/turso_platform.rs")
        || ctx.norm.contains("r136/turso_platform.rs")
    {
        let bad_init = extract_all_rust_fn_spans(prod, None, "init_new_database_schema")
            .into_iter()
            .any(|b| !b.contains("open_remote_libsql_with_namespace"));
        let bad_del = extract_all_rust_fn_spans(prod, None, "delete_user_database")
            .into_iter()
            .any(|b| b.contains("delete_database_named") && !b.contains("namespace_for_user"));
        if bad_init || bad_del {
            emit_sqld_r136(ctx, findings, "TursoPlatformClient must use open_remote_libsql_with_namespace and delete legacy namespace_for_user on internal sqld");
        }
        return;
    }
    if (ctx.norm.ends_with("services/user_vault.rs") || ctx.norm.contains("r136/user_vault.rs"))
        && (prod.contains("fn sqld_namespace_slug(")
            || extract_all_rust_fn_spans(prod, None, "delete_user_database")
                .into_iter()
                .any(|b| b.contains("delete_database_named") && !b.contains("namespace_for_user")))
    {
        emit_sqld_r136(ctx, findings, "UserVaultWriter must align JWT claims.id with db_name and delete legacy namespace_for_user on internal sqld");
    }
}

fn check_native_swift_r136(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let is_macos_webview = raw.contains("WKScriptMessageHandler")
        && (ctx.norm.contains("macos/") || ctx.norm.contains("r136/ContentView.swift"));
    if is_macos_webview {
        let bare_allowed_in_bridge =
            raw.split("func userContentController")
                .nth(1)
                .is_some_and(|blk| {
                    let head = blk.split("private static func").next().unwrap_or(blk);
                    head.contains("Self.isAllowedOrigin(")
                        && !head.contains("Self.isFirstPartyOrigin(")
                });
        let unguarded_async_eval = raw
            .split("private func postResponse")
            .nth(1)
            .and_then(|s| s.split("private func pushMidiEvent").next())
            .is_some_and(|blk| {
                blk.contains("evaluateJavaScript(") && !blk.contains("isFirstPartyOrigin(")
            });
        let auto_confirm = raw
            .split("runJavaScriptConfirmPanelWithMessage")
            .nth(1)
            .and_then(|s| s.split("runJavaScriptTextInputPanelWithPrompt").next())
            .is_some_and(|blk| blk.contains("completionHandler(true)") && !blk.contains("NSAlert"));
        let unguarded_shim =
            raw.contains("enum NativeBridgeScript") && !raw.contains("window.location.origin");
        if bare_allowed_in_bridge || unguarded_async_eval || auto_confirm || unguarded_shim {
            findings.push(make_finding(
                "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001",
                Severity::Critical,
                "macOS WKWebView bridge must enforce first-party origin checks and NSAlert confirm panels",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if raw.contains("PilotVault")
        && raw.contains("AES.GCM.seal(")
        && !raw.contains("authenticating:")
    {
        findings.push(make_finding(
            "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001",
            Severity::Critical,
            "Native PilotVault AES.GCM backups must bind per-user authenticating AAD",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_js_uri_attr_r136(ctx: &RoundScanCtx<'_>, content: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/vendor/")
        || ctx.norm.contains(".min.")
        || ctx.norm.contains("node_modules")
    {
        return;
    }
    let has_scoped_uri_validator = content.contains("sanitizeSafeHref")
        || content.contains("safeHttpsUrl")
        || content.contains("isSafeDataImageUrl")
        || content.contains("normalizeSafeSameOriginRedirect");
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }
        let has_attr_escape =
            trimmed.contains("href=\"${escapeHtml(") || trimmed.contains("src=\"${escapeHtml(");
        if !has_attr_escape {
            continue;
        }
        let inline_safe = trimmed.contains("sanitizeSafeHref")
            || trimmed.contains("safeHttpsUrl")
            || trimmed.contains("isSafeDataImageUrl");
        let prevalidated_var = has_scoped_uri_validator
            && (trimmed.contains("safeHostUrl")
                || trimmed.contains("safeGuestUrl")
                || trimmed.contains("safeHref")
                || trimmed.contains("safeUrl"));
        if !inline_safe && !prevalidated_var {
            findings.push(make_finding(
                "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
                Severity::High,
                "href/src HTML attributes using escapeHtml() must validate the URI scheme (sanitizeSafeHref/safeHttpsUrl)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn emit_bio_r136(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, msg: &str) {
    findings.push(make_finding(
        "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001",
        Severity::High,
        msg,
        ctx.file.to_path_buf(),
        1,
    ));
}

fn check_biostat_scale_and_granger_r136(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("sweep/mod.rs") || ctx.norm.contains("r136/sweep_mod.rs"))
        && extract_all_rust_fn_spans(prod, None, "log_values")
            .into_iter()
            .any(|b| b.contains("1e-12"))
    {
        emit_bio_r136(
            ctx,
            findings,
            "SweepRunner::log_values must not clamp micro-scale bounds to 1e-12",
        );
        return;
    }
    if (ctx.norm.ends_with("sensitivity/sobol_sampling.rs")
        || ctx.norm.contains("r136/sobol_sampling.rs"))
        && (prod.contains(".max(0.001)")
            || prod.contains("safe_lower.max(1e-6)")
            || prod.contains("var_y <= 1e-12")
            || prod.contains(").abs() < 1e-12"))
    {
        emit_bio_r136(ctx, findings, "sobol_sampling.rs must use scale-relative ULP/domain guards without 0.001/1e-6/1e-12 floors");
        return;
    }
    if (ctx.norm.ends_with("sensitivity/morris.rs") || ctx.norm.contains("r136/morris.rs"))
        && extract_all_rust_fn_spans(prod, None, "run_trajectory")
            .into_iter()
            .any(|b| b.contains("actual_delta.abs() > 1e-12"))
    {
        emit_bio_r136(ctx, findings, "morris.rs::run_trajectory must use parameter-span-relative delta guard instead of 1e-12");
        return;
    }
    if (ctx.norm.ends_with("cross_validation/metrics.rs")
        || ctx.norm.contains("r136/cv_metrics.rs"))
        && (prod.contains("ss_tot <= 1e-12")
            || prod.contains("var_tot <= 1e-12")
            || prod.contains("t.abs() > 1e-10"))
    {
        emit_bio_r136(ctx, findings, "cross_validation/metrics.rs must use scale-relative TSS/variance guards for R2, EV, and MAPE");
        return;
    }
    check_biostat_granger_and_stats_r136(ctx, prod, findings);
}

fn check_biostat_granger_and_stats_r136(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("testnet-agent-bridge/src/metrics.rs")
        || ctx.norm.contains("r136/bridge_metrics.rs")
    {
        let bad_g = extract_all_rust_fn_spans(prod, None, "granger_causality_test")
            .into_iter()
            .any(|b| {
                b.contains("f_statistic > 3.0")
                    || b.contains("<= 2 * max_lag + 1")
                    || !b.contains("FisherSnedecor")
            });
        let bad_m = extract_all_rust_fn_spans(prod, None, "mann_whitney_u_test")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "calculate_correlation",
            ))
            .any(|b| b.contains("<= 1e-12") || b.contains("partial_cmp"));
        if bad_g || bad_m {
            emit_bio_r136(ctx, findings, "testnet-agent-bridge metrics must use Householder-QR ADL Granger F-test with FisherSnedecor, total_cmp ties, and scale-invariant variance checks");
        }
        return;
    }
    if ctx.norm.ends_with("sim-runner/src/stats.rs") || ctx.norm.contains("r136/runner_stats.rs") {
        let bad_gini = extract_all_rust_fn_spans(prod, None, "gini_coefficient")
            .into_iter()
            .any(|b| b.contains("partial_cmp"));
        let bad_fz = extract_all_rust_fn_spans(prod, None, "fisher_z_ci")
            .into_iter()
            .any(|b| b.contains("1.96") || b.contains("0.9999"));
        let bad_scale = extract_all_rust_fn_spans(prod, None, "cohens_d_with_ci")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "pearson_r"))
            .any(|b| b.contains("< 1e-15"));
        if bad_gini || bad_fz || bad_scale {
            emit_bio_r136(ctx, findings, "sim-runner/src/stats.rs must use total_cmp, exact normal_cdf_inv(0.975), and scale-relative dispersion guards");
        }
    }
}

fn check_modular_migration_lock_r136(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let emit_lock = |findings: &mut Vec<Finding>, msg: &str| {
        findings.push(make_finding(
            "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
            Severity::High,
            msg,
            ctx.file.to_path_buf(),
            1,
        ));
    };

    if (ctx.norm.ends_with("routes/staging/plaid/mod.rs") || ctx.norm.contains("r136/plaid_mod.rs"))
        && !prod.contains("pub mod legacy;")
    {
        emit_lock(
            findings,
            "routes/staging/plaid/mod.rs must preserve modular `pub mod legacy;` separation",
        );
        return;
    }

    if (ctx.norm.ends_with("blockchain/src/rpc/api/mod.rs")
        || ctx.norm.contains("r136/blockchain_rpc_api_mod.rs"))
        && (!prod.contains("mod anchor;")
            || !prod.contains("mod broadcaster;")
            || !prod.contains("mod verify;"))
    {
        emit_lock(
            findings,
            "blockchain/src/rpc/api/mod.rs must preserve modular anchor/broadcaster/verify submodules",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round136_smoke_covers_all_paths() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::FreshCredit,
            PalletKind::Research,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "r136/vault_guard.rs",
                "fn open_remote_connection() { let _ = Builder::new_remote(); }",
            ),
            (
                "r136/ContentView.swift",
                "class C: WKScriptMessageHandler { func userContentController() { Self.isAllowedOrigin(u) } }",
            ),
            ("r136/vote.js", "const s = `<img src=\"${escapeHtml(u)}\">`;"),
            (
                "r136/bridge_metrics.rs",
                "fn granger_causality_test() { if f_statistic > 3.0 {} }",
            ),
            ("r136/plaid_mod.rs", "pub mod handlers;"),
            ("scripts/sync-foundations.sh", "crates/sim-core\n"),
        ] {
            if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, src, &pallets) {
                check_round136_rules(&ctx, &mut out);
            }
        }
        assert_eq!(out.len(), 6);
    }
}
