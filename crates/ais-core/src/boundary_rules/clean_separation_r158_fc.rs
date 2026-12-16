use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round158_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_experiment_honesty_r158_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_payment_conservation_and_cents_r158_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_portal_routes_upstash_and_crm_oauth_r158_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_experiment_honesty_r158_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_exp = ctx.norm.contains("crates/sim-runner/src/experiment/")
        || ctx.norm.contains("crates/sim-core/src/experiments/")
        || ctx.norm.contains("r158_fc/exp_honesty.rs");
    if !in_exp {
        return;
    }

    let has_fake_pharm = prod.contains("baseline + 0.20f32")
        || prod.contains("baseline + pde4b_level * 0.25")
        || prod.contains("((post_mean - pre_mean) / pre_std).abs()");
    let has_2x_anova = prod.contains("let ss_treatment = n * (mean_post - mean_pre).powi(2);");
    let has_unweighted_cohens = prod.contains("((var1 + var2) / 2.0).sqrt()");
    let has_hashmap_parents = prod.contains("by_parents: HashMap<");

    if has_fake_pharm || has_2x_anova || has_unweighted_cohens || has_hashmap_parents {
        emit(
            ctx,
            findings,
            "EXPERIMENT-EXTRACTOR-HONESTY-AND-BTREEMAP-001",
            Severity::Critical,
            "Experiment extractors must not inject synthetic post-treatment constants, 2x ANOVA SS_between, unweighted pooled Cohen's d, or HashMap lineage iteration",
        );
    }
}

fn check_payment_conservation_and_cents_r158_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "PAYMENT-8STATE-CONSERVATION-AND-I64-CENTS-001";
    if (ctx.norm.ends_with("adapters/src/db/payments/repo.rs")
        || ctx.norm.ends_with("usecases/stripe_connect/mod.rs")
        || ctx.norm.contains("r158_fc/pay_cons.rs"))
        && (prod.contains("status IN ('Completed', 'Refunded') AND payment_type != 'Refund'")
            || prod.contains("PaymentStatus::Completed | PaymentStatus::Refunded"))
        && (!prod.contains("Refunding") || !prod.contains("Disputed"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Payment stats and StripeConnect payout aggregations must conserve Refunding and Disputed charges alongside Completed/Refunded and exclude lost disputes",
        );
        return;
    }

    if (ctx.norm.ends_with("routes/consumer/activity.rs")
        || ctx
            .norm
            .ends_with("routes/consumer/dashboard/activities.rs")
        || ctx.norm.contains("r158_fc/pay_cons.rs"))
        && (prod.contains("cents as i32") || prod.contains("amount_cents as i32"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Consumer activity currency formatting must use exact i64 arithmetic (never truncate cents as i32)",
        );
        return;
    }

    if ctx.norm.ends_with("routes/consumer/profile.rs") || ctx.norm.contains("r158_fc/pay_cons.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "payment_activity_status") {
            if span.contains("_ => \"pending\"") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "Consumer profile payment_activity_status must map Failed/Cancelled/Disputed explicitly to failed rather than wildcard pending",
                );
                return;
            }
        }
    }
}

fn check_portal_routes_upstash_and_crm_oauth_r158_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    let portal_rule = "PROTECTED-PORTAL-ROUTE-TABLE-AND-UPSTASH-PIPELINE-001";
    if (ctx.norm.ends_with("shared-lib/src/protected-auth.ts")
        || ctx.norm.contains("r158_fc/portal_rl.ts"))
        && js.contains("export async function loginAction")
        && (!js.contains("PORTAL_PATHS") || !js.contains("checkRateLimit"))
    {
        emit(
            ctx,
            findings,
            portal_rule,
            Severity::Critical,
            "protected-auth.ts must use canonical PORTAL_PATHS and enforce checkRateLimit throttling in loginAction",
        );
        return;
    }
    if (ctx.norm.ends_with("components/server-login-page.tsx")
        || ctx.norm.contains("r158_fc/portal_rl.ts"))
        && js.contains("redirect(`/${locale}/${pageType}`)")
    {
        emit(
            ctx,
            findings,
            portal_rule,
            Severity::Critical,
            "ServerLoginLayout must resolve redirects via getPortalPaths rather than unvalidated /${locale}/${pageType}",
        );
        return;
    }
    if (ctx.norm.ends_with("shared-lib/src/rate-limiter.ts")
        || ctx.norm.contains("r158_fc/portal_rl.ts"))
        && js.contains("const requestCount = results[2];")
    {
        emit(
            ctx,
            findings,
            portal_rule,
            Severity::Critical,
            "checkRateLimitRedis must unwrap Upstash /pipeline { result } objects (results[2]?.result) rather than reading raw object",
        );
        return;
    }

    let is_crm_auth = (ctx.norm.contains("logic-functions/")
        && (ctx.norm.contains("auth") || ctx.norm.contains("token-helper"))
        && ctx.norm.ends_with(".ts"))
        || ctx.norm.contains("r158_fc/crm_oauth.ts");
    if is_crm_auth
        && js.contains("data.access_token")
        && js.contains("data.expires_in")
        && !js.contains("parseValidOAuthTokenPayload")
    {
        emit(
            ctx,
            findings,
            "CRM-OAUTH-TOKEN-CACHE-VALIDATION-001",
            Severity::High,
            "CRM OAuth token refresh modules must validate access_token and finite positive expires_in via parseValidOAuthTokenPayload before caching",
        );
    }
}
