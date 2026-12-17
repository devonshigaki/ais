use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round167_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_bridge_and_runner_r167_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_proxy_and_vault_ns_r167_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_wallet_and_vault_js_r167_fc(ctx, js, findings);
        }
        check_template_js_concat_r167_fc(ctx, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_proxy_and_vault_ns_r167_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("routes/telemetry_proxy.rs")
        || ctx.norm.contains("r167_fc/telemetry_proxy.rs")
    {
        let missing_no_redirect = !prod.contains("shared_no_redirect_client");
        let missing_ssrf = !prod.contains("is_ssrf_safe_url_syntax");
        let missing_method_allow = !prod.contains("METHOD_NOT_ALLOWED");
        let missing_body_limit = !prod.contains("DefaultBodyLimit::max");
        let missing_nosniff = !prod.contains("X_CONTENT_TYPE_OPTIONS");
        if missing_no_redirect
            || missing_ssrf
            || missing_method_allow
            || missing_body_limit
            || missing_nosniff
        {
            emit(
                ctx,
                findings,
                "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001",
                Severity::Critical,
                "telemetry_proxy must enforce HTTP method allowlist, 2MB body limit, shared_no_redirect_client, SSRF upstream validation, and nosniff/sandbox headers",
            );
            return;
        }
    }

    if ctx.norm.ends_with("services/user_vault.rs") || ctx.norm.contains("r167_fc/user_vault.rs") {
        let unsafe_ensure = extract_all_rust_fn_spans(prod, None, "ensure_internal_sqld_namespace")
            .into_iter()
            .any(|b| !b.contains("is_safe_sqld_namespace_id"));
        let unsafe_delete = extract_all_rust_fn_spans(prod, None, "delete_internal_sqld_namespace")
            .into_iter()
            .any(|b| !b.contains("is_safe_sqld_namespace_id"));
        if unsafe_ensure || unsafe_delete {
            emit(
                ctx,
                findings,
                "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001",
                Severity::Critical,
                "user_vault internal sqld namespace helpers must validate db_name via is_safe_sqld_namespace_id",
            );
            return;
        }
    }

    if ctx.norm.ends_with("services/turso_platform.rs")
        || ctx.norm.contains("r167_fc/turso_platform.rs")
    {
        let unsafe_create = extract_all_rust_fn_spans(prod, None, "create_internal_sqld_namespace")
            .into_iter()
            .any(|b| !b.contains("is_safe_sqld_namespace_id"));
        let unsafe_browser_url =
            extract_all_rust_fn_spans(prod, None, "browser_database_url_for_db_with")
                .into_iter()
                .any(|b| !b.contains("is_safe_sqld_namespace_id") || !b.contains(":8081"));
        if unsafe_create || unsafe_browser_url {
            emit(
                ctx,
                findings,
                "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001",
                Severity::Critical,
                "turso_platform namespace creation and browser URL builder must enforce is_safe_sqld_namespace_id and reject :8081/userinfo",
            );
        }
    }
}

fn check_wallet_and_vault_js_r167_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("static/js/wallet-connect-reown.js")
        || ctx.norm.contains("r167_fc/wallet_reown.js"))
        && (js.contains("@reown/appkit@latest")
            || js.contains("@reown/appkit-adapter-ethers@latest")
            || js.contains("'Value: ' + projectId")
            || !js.contains("EVM_ADDR_RE"))
    {
        emit(
            ctx,
            findings,
            "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002",
            Severity::High,
            "wallet-connect-reown.js must pin Reown ESM versions, redact projectId from errors, and validate EVM addresses",
        );
        return;
    }

    if (ctx.norm.ends_with("static/js/pilot-vault-storage.js")
        || ctx.norm.contains("r167_fc/pilot_vault.js"))
        && (!js.contains("MIN_PBKDF2_ITERATIONS")
            || !js.contains("MAX_PBKDF2_ITERATIONS")
            || js.contains("if (bundle.sha256_manifest) {")
            || js.contains("targetUserId && 'user_id' in rawRow"))
    {
        emit(
            ctx,
            findings,
            "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002",
            Severity::Critical,
            "pilot-vault-storage.js must bound PBKDF2 iterations, verify salt/IV lengths, mandate sha256_manifest, and bind imported rows to targetUserId",
        );
        return;
    }

    if (ctx.norm.ends_with("static/js/payments-vault-feed.js")
        || ctx.norm.contains("r167_fc/payments_feed.js"))
        && !js.contains("rowMatchesActiveUser")
    {
        emit(
            ctx,
            findings,
            "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002",
            Severity::High,
            "payments-vault-feed.js must enforce rowMatchesActiveUser before persisting settlement or receipt rows",
        );
    }
}

fn check_template_js_concat_r167_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("templates/shared/connect/index_js_uspto_a.html")
        || ctx.norm.contains("r167_fc/template_uspto.html"))
        && ctx.raw.contains("'border-border') hover-secondary")
    {
        emit(
            ctx,
            findings,
            "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002",
            Severity::High,
            "Inline template JS contains broken string concatenation missing `+ '` before CSS class",
        );
    }
}

fn check_bridge_and_runner_r167_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/testnet-agent-bridge/src/handlers.rs")
        || ctx.norm.contains("r167_fc/bridge_handlers.rs")
    {
        let leaks_err = extract_all_rust_fn_spans(prod, None, "anchor_handler")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "verify_handler"))
            .any(|b| b.contains("(StatusCode::INTERNAL_SERVER_ERROR, e)"));
        if leaks_err {
            emit(
                ctx,
                findings,
                "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003",
                Severity::High,
                "testnet-agent-bridge handlers must redact raw RPC error strings from 500 HTTP responses",
            );
            return;
        }
    }

    if (ctx
        .norm
        .ends_with("crates/testnet-agent-bridge/src/main.rs")
        || ctx.norm.contains("r167_fc/bridge_main.rs"))
        && (!prod.contains("security_and_timeout_middleware")
            || !prod.contains("tokio::time::timeout"))
    {
        emit(
            ctx,
            findings,
            "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003",
            Severity::High,
            "testnet-agent-bridge must enforce request timeout and security headers via Axum middleware",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("crates/testnet-agent-bridge/src/metrics.rs")
        || ctx.norm.contains("r167_fc/bridge_metrics.rs"))
        && (prod.contains("let mut mat: Vec<Vec<f64>> = cols.to_vec();")
            || !prod.contains("y_dev_max"))
    {
        emit(
            ctx,
            findings,
            "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003",
            Severity::High,
            "testnet-agent-bridge Householder QR and Granger test must equilibrate columns and center-scale target y_dev_max",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("crates/sim-runner/src/experiment/stats.rs")
        || ctx.norm.contains("r167_fc/runner_stats2.rs"))
        && (prod.contains("let max_sq: f32 = clean")
            || !prod.contains("compute_r2_clean_f64")
            || !prod.contains("pearson_from_clean_f32"))
    {
        emit(
            ctx,
            findings,
            "SIM-RUNNER-DECOUPLED-R2-AND-PEARSON-EQUIVARIANCE-R167-FC-004",
            Severity::High,
            "sim-runner experiment stats must use decoupled-scale compute_r2_clean_f64 and scale-invariant pearson_from_clean_f32",
        );
    }
}
