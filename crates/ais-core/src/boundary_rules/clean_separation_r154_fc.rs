use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round154_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("app/static/js/libsql-browser-opfs.js")
            || ctx.norm.contains("r154_fc/browser_close.js"))
    {
        check_browser_db_close_scrub_r154_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_rate_limit_connect_info_r154_fc(ctx, prod, findings);
        check_router_layer_order_and_upload_r154_fc(ctx, prod, findings);
        check_wiring_facade_encapsulation_r154_fc(ctx, prod, findings);
        check_stripe_revocation_and_uuid_r154_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_live_estimator_and_btreemap_r154_fc(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_rate_limit_connect_info_r154_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_main = ctx.norm.ends_with("/src/main.rs") || ctx.norm.contains("r154_fc/main.rs");
    if !is_main {
        return;
    }
    if (prod.contains("RateLimitLayer") || prod.contains("rate_limit_layer"))
        && prod.contains("serve(")
        && prod.contains("listener")
        && !prod.contains("into_make_service_with_connect_info")
    {
        emit(
            ctx,
            findings,
            "AXUM-RATE-LIMIT-CONNECT-INFO-002",
            Severity::High,
            "Any Axum service mounting RateLimitLayer must serve via into_make_service_with_connect_info::<SocketAddr>()",
        );
    }
}

fn check_router_layer_order_and_upload_r154_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002";
    let is_route_composer = ctx.norm.contains("apps/product/api/src/routes/groups/")
        || ctx
            .norm
            .contains("apps/product/app/src/routes/router/protected/")
        || ctx.norm.contains("r154_fc/router.rs")
        || ctx.norm.contains("r154_fc/groups.rs");
    if !is_route_composer {
        return;
    }

    for fn_name in [
        "create_routes",
        "create_payment_routes",
        "create_data_connect_routes",
        "create_protected_routes",
        "provider_routes",
        "consumer_routes",
        "shared_routes",
        "archive_upload_routes",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if let Some(idem_idx) = span.rfind("idempotency_middleware") {
                let auth_idx = [
                    span.rfind("require_auth"),
                    span.rfind("require_admin_auth"),
                    span.rfind("require_scim_auth"),
                ]
                .into_iter()
                .flatten()
                .max();
                if let Some(a_idx) = auth_idx {
                    if a_idx < idem_idx {
                        emit(
                            ctx,
                            findings,
                            rule,
                            Severity::Critical,
                            "Router must layer idempotency_middleware inner to (before) require_*auth so IdempotencyPrincipal is populated first",
                        );
                        return;
                    }
                }
                if span.contains("archive_chunk_limit_bytes")
                    || span.contains("NATIVE_HEALTH_UPLOAD_BODY_LIMIT")
                    || span.contains("64 * 1024 * 1024")
                {
                    emit(
                        ctx,
                        findings,
                        rule,
                        Severity::High,
                        "64 MiB upload routes must not be wrapped by the 1 MiB idempotency middleware buffer",
                    );
                    return;
                }
            }
            if matches!(
                fn_name,
                "provider_routes" | "consumer_routes" | "shared_routes"
            ) && span.contains(".merge(")
            {
                let last_merge = span.rfind(".merge(");
                let last_csrf = span.rfind("csrf_middleware");
                if match (last_merge, last_csrf) {
                    (_, None) => true,
                    (Some(m), Some(c)) => c < m,
                    (None, Some(_)) => false,
                } {
                    emit(
                        ctx,
                        findings,
                        rule,
                        Severity::Critical,
                        "Protected app routers must apply csrf_middleware at the outer router level covering all merged mutation groups",
                    );
                    return;
                }
            }
        }
    }
}

fn check_wiring_facade_encapsulation_r154_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_app =
        ctx.norm.contains("apps/product/app/src/") || ctx.norm.contains("r154_fc/app_reach.rs");
    if !in_app {
        return;
    }
    let allowed = ctx.norm.ends_with("apps/product/app/src/lib.rs")
        || ctx.norm.ends_with("apps/product/app/src/state.rs")
        || ctx.norm.contains("apps/product/app/src/wiring/")
        || ctx.norm.contains("apps/product/app/src/wiring_legacy/");
    if !allowed && prod.contains("wiring_legacy") {
        emit(
            ctx,
            findings,
            "WIRING-FACADE-ENCAPSULATION-002",
            Severity::High,
            "App modules outside lib.rs/state.rs/wiring/ must import from crate::wiring, never crate::wiring_legacy",
        );
    }
}

fn check_stripe_revocation_and_uuid_r154_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "STRIPE-CONNECT-REVOCATION-AND-UUID-AUTH-002";
    if ctx.norm.ends_with("services/stripe_connect_ownership.rs")
        || ctx.norm.contains("r154_fc/stripe_connect.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "bind_provider_stripe_account") {
            if span.contains("ON CONFLICT") && !span.contains("IN ('connected', 'revoked')") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "bind_provider_stripe_account ON CONFLICT upsert must preserve terminal 'revoked' status",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("routes/stripe_connect/handlers.rs")
        || ctx.norm.contains("r154_fc/stripe_connect.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "parse_refund_request") {
            if span.contains("auth_user_id") && span.contains(".parse()") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "parse_refund_request must accept Entra UUID string user_ids rather than parsing auth_user_id as i64",
                );
                return;
            }
        }
    }
}

fn check_browser_db_close_scrub_r154_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    let Some(idx) = src.find("function closeDatabase") else {
        return;
    };
    let tail = &src[idx..src.len().min(idx + 1600)];
    let ok = tail.contains("authTokenStored = null")
        && tail.contains("saveSingletonState()")
        && tail.contains("clearDbSession()");
    if !ok {
        emit(
            ctx,
            findings,
            "BROWSER-DB-CLOSE-SINGLETON-SCRUB-002",
            Severity::Critical,
            "closeDatabase() in libsql-browser-opfs.js must scrub authTokenStored, saveSingletonState(), and clearDbSession()",
        );
    }
}

fn check_sim_live_estimator_and_btreemap_r154_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-CORE-LIVE-ESTIMATOR-AND-BTREEMAP-002";
    let in_sim = ctx.norm.contains("crates/sim-core/src/experiments/")
        || ctx.norm.contains("r154_fc/sim_est.rs");
    if !in_sim {
        return;
    }
    for fn_name in ["fit_power_law", "simulate_avalance_sizes"] {
        if let Some(pos) = prod.find(&format!("fn {fn_name}")) {
            let prefix = &prod[pos.saturating_sub(140)..pos];
            if prefix.contains("allow(dead_code)") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "Statistical avalanche/Hill estimator methods in sim-core must be live in Experiment::run(), never #[allow(dead_code)]",
                );
                return;
            }
        }
    }
    if prod.contains("HashMap") && prod.contains(".values().map(") && prod.contains(".sum::<f64>()")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "sim-core floating-point reductions over map values must use BTreeMap instead of HashMap to eliminate SipHash ULP drift",
        );
    }
}
