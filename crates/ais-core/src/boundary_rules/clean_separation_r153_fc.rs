use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round153_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("app/static/js/libsql-browser-opfs.js")
            || ctx.norm.contains("r153_fc/browser_db.js"))
    {
        check_browser_vault_session_binding_r153_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_axum_connect_info_r153_fc(ctx, prod, findings);
        check_protected_router_idempotency_r153_fc(ctx, prod, findings);
        check_stripe_deauth_revocation_r153_fc(ctx, prod, findings);
        check_shared_wiring_and_visibility_r153_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_seeded_and_cohort_honesty_r153_fc(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_axum_connect_info_r153_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_entrypoint = ctx.norm.ends_with("apps/product/api/src/main.rs")
        || ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r153_fc/main.rs");
    if !is_entrypoint {
        return;
    }
    if prod.contains("serve(")
        && prod.contains("listener")
        && !prod.contains("into_make_service_with_connect_info")
    {
        emit(
            ctx,
            findings,
            "AXUM-CONNECT-INFO-RATE-LIMIT-001",
            Severity::High,
            "Axum server entrypoints must use into_make_service_with_connect_info::<SocketAddr>() so RateLimitLayer receives real peer IPs",
        );
    }
}

fn check_protected_router_idempotency_r153_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001";
    let is_protected = ctx.norm.ends_with("routes/router/protected/provider.rs")
        || ctx.norm.ends_with("routes/router/protected/consumer.rs")
        || ctx.norm.contains("r153_fc/protected.rs");
    if is_protected && !prod.contains("idempotency_middleware_fn") {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Protected consumer and provider routers must apply idempotency_middleware_fn() inner to require_auth",
        );
        return;
    }
    let is_native_health = ctx.norm.ends_with("routes/groups/native_health.rs")
        || ctx.norm.contains("r153_fc/native_health.rs");
    if is_native_health {
        for span in extract_all_rust_fn_spans(prod, None, "create_routes") {
            if span.contains("NATIVE_HEALTH_UPLOAD_BODY_LIMIT")
                && span.contains("idempotency_middleware_for_mutations")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "64 MiB native_health upload routes must not be wrapped by the 1 MiB idempotency_middleware_for_mutations buffer",
                );
                return;
            }
        }
    }
}

fn check_stripe_deauth_revocation_r153_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "STRIPE-CONNECT-DEAUTH-REVOCATION-001";
    let is_stripe_wh = ctx.norm.ends_with("app/src/routes/webhooks/stripe.rs")
        || ctx.norm.ends_with("jobs/webhook_processor_providers.rs")
        || ctx.norm.contains("r153_fc/stripe_deauth.rs");
    if !is_stripe_wh {
        return;
    }
    if prod.contains("\"account.updated\"")
        && !prod.contains("\"account.application.deauthorized\"")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Stripe webhook processors must handle account.application.deauthorized and revoke the connected acct_* settlement row",
        );
    }
}

fn check_browser_vault_session_binding_r153_fc(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if !src.contains("loadDbSession") {
        return;
    }
    let has_user_binding = src.contains("resolveActiveDomUserId") && src.contains("expectedUserId");
    let redacts_token = !src.contains("function getSessionInfo() {\n  return loadDbSession();")
        && src.contains("hasToken:");
    if !has_user_binding || !redacts_token {
        emit(
            ctx,
            findings,
            "BROWSER-VAULT-SESSION-USER-BIND-001",
            Severity::Critical,
            "libsql-browser-opfs.js must bind sessionStorage DB credentials to active DOM user identity and redact bearer tokens from getSessionInfo()",
        );
    }
}

fn check_shared_wiring_and_visibility_r153_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SHARED-WIRING-SQLD-SPLIT-FAILCLOSED-001";
    if ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx.norm.contains("r153_fc/shared_wiring.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "split_sqld_namespace_url") {
            if span.contains("(trimmed.to_string(), None)") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "split_sqld_namespace_url must fail closed with (String::new(), None) on rejected URLs instead of returning raw input",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("apps/product/app/src/lib.rs")
        || ctx.norm.contains("r153_fc/app_lib.rs"))
        && prod.contains("pub mod wiring_legacy;")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "apps/product/app/src/lib.rs must restrict wiring_legacy to pub(crate) mod wiring_legacy;",
        );
    }
}

fn check_sim_seeded_and_cohort_honesty_r153_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-EXPERIMENT-SEEDED-AND-COHORT-HONESTY-001";
    let in_sim_exp = ctx.norm.contains("crates/sim-core/src/experiments/")
        || ctx.norm.contains("r153_fc/sim_exp");
    if !in_sim_exp {
        return;
    }
    let has_unseeded_rand = prod.contains("rand::random") || prod.contains("rand::thread_rng");
    let has_vacuous_tau_band = prod.contains("0.5 + 0.15 *") && prod.contains("*p_tau < 0.3");
    let has_discrete_pareto_bias = prod.contains(".min(1000.0) as usize")
        || prod.contains("1.0 + (mean_size / 10.0).min(2.0)");
    if has_unseeded_rand || has_vacuous_tau_band || has_discrete_pareto_bias {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "sim-core experiments must use seeded StdRng, full-support cohorts, and continuous Hill MLE without discretization bias",
        );
    }
}
