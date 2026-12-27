use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round213_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_logo_proxy_r213(ctx, prod, findings)
        || check_account_switching_r213(ctx, prod, findings)
    {
        return;
    }
    check_analytics_live_repo_r213(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_logo_proxy_r213(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("routes/logo_proxy.rs") || ctx.norm.contains("r213_fc/logo_proxy.rs"))
        && prod.contains("fn proxy_logo")
        && (prod.contains("reqwest::get(")
            || !prod.contains("is_allowed_raster_content_type")
            || !prod.contains("content-security-policy")
            || !prod.contains("reqwest::Url::parse"))
    {
        emit(
            ctx,
            findings,
            "LOGO-PROXY-POOLED-CLIENT-RASTER-MIME-AND-SVG-CSP-R213-FC-001",
            Severity::High,
            "logo_proxy must use a pooled redirect-disabled client, enforce raster MIME allowlist + sandbox CSP + nosniff, and parse Plaid URLs via reqwest::Url::parse",
        );
        return true;
    }
    false
}

fn check_account_switching_r213(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("routes/account_switching.rs")
        || ctx.norm.contains("r213_fc/account_switching.rs"))
        && prod.contains("fn finalize_role_switch")
        && (prod.contains("session_token = %params.session_token")
            || !prod.contains("format_active_role_cookie")
            || !prod.contains("CACHE_CONTROL"))
    {
        emit(
            ctx,
            findings,
            "ROLE-SWITCH-FAILCLOSED-SECURE-COOKIE-AND-NO-TOKEN-LOG-R213-FC-002",
            Severity::Critical,
            "account_switching must never log session_token, must fail closed on missing switching session, and must emit Secure + Cache-Control: no-store role cookies",
        );
        return true;
    }
    if (ctx.norm.ends_with("role_management/repo/rest/crud.rs")
        || ctx.norm.contains("r213_fc/role_crud.rs"))
        && (prod.contains("for token: {}\", session_token")
            || prod.contains("switching session: {}\", session_token"))
    {
        emit(
            ctx,
            findings,
            "ROLE-SWITCH-FAILCLOSED-SECURE-COOKIE-AND-NO-TOKEN-LOG-R213-FC-002",
            Severity::Critical,
            "role_management CRUD adapter must never log raw switching session tokens",
        );
        return true;
    }
    false
}

fn check_analytics_live_repo_r213(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/analytics.rs") || ctx.norm.contains("r213_fc/analytics.rs"))
        && prod.contains("fn conversion_funnel_dashboard")
        && (prod.contains("OfferAnalyticsService::new()")
            || !prod.contains("OfferAnalyticsService::with_repository"))
    {
        emit(
            ctx,
            findings,
            "ANALYTICS-ROUTES-LIVE-REPO-AND-BOUNDED-CUSTOM-RANGE-R213-FC-003",
            Severity::High,
            "analytics routes must wire OfferAnalyticsService::with_repository(state.offer_analytics_repo) instead of mock ::new()",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round213_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r213_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r213_fc/logo_proxy.rs",
            "async fn proxy_logo() { let _ = reqwest::get(\"x\"); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "LOGO-PROXY-POOLED-CLIENT-RASTER-MIME-AND-SVG-CSP-R213-FC-001"));
        assert!(run(
            "relocated/r213_fc/account_switching.rs",
            "async fn finalize_role_switch() { info!(session_token = %params.session_token, \"x\"); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ROLE-SWITCH-FAILCLOSED-SECURE-COOKIE-AND-NO-TOKEN-LOG-R213-FC-002"));
        assert!(run(
            "relocated/r213_fc/analytics.rs",
            "async fn conversion_funnel_dashboard() { let _ = OfferAnalyticsService::new(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ANALYTICS-ROUTES-LIVE-REPO-AND-BOUNDED-CUSTOM-RANGE-R213-FC-003"));
        assert!(run(
            "relocated/r213_fc/analytics.rs",
            "async fn conversion_funnel_dashboard() { let _ = OfferAnalyticsService::with_repository(r); }\n"
        )
        .is_empty());
    }
}
