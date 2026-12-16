use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round161_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_meta_and_cv_r161_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_scim_and_webhook_r161_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_headers_and_crm_r161_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_meta_and_cv_r161_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("validation/meta/heterogeneity.rs")
        || ctx.norm.contains("r161_fc/meta_het.rs"))
        && (extract_all_rust_fn_spans(prod, None, "hedges_estimator")
            .into_iter()
            .any(|b| !b.contains("l_inf_joint_scale"))
            || extract_all_rust_fn_spans(prod, None, "hunter_schmidt")
                .into_iter()
                .any(|b| !b.contains("l_inf_joint_scale")))
    {
        emit(
            ctx,
            findings,
            "SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001",
            Severity::High,
            "hedges_estimator and hunter_schmidt must use L_inf joint equilibration (l_inf_joint_scale)",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/cross_validation/fold.rs")
        || ctx.norm.contains("r161_fc/cv_fold.rs"))
        && (prod.contains("n as f64 * fraction * 0.8")
            || (prod.contains(".map(|sw| fold.train_indices.iter().map(|&i| sw[i])")
                && !prod.contains("sw.len() > max_idx")))
    {
        emit(
            ctx,
            findings,
            "SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001",
            Severity::High,
            "CrossValidator learning_curve and nested_validate must bound train_size and auxiliary slices",
        );
    }
}

fn check_scim_and_webhook_r161_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("api/src/middleware/scim_auth.rs")
        || ctx.norm.contains("r161_fc/scim_auth.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "optional_scim_auth") {
            if !span.contains("is_placeholder_scim_token(") {
                emit(
                    ctx,
                    findings,
                    "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001",
                    Severity::Critical,
                    "optional_scim_auth must share is_placeholder_scim_token pre-DB gating",
                );
                return;
            }
        }
    }

    if ctx.norm.ends_with("routes/webhooks/stripe.rs") || ctx.norm.contains("r161_fc/stripe_wh.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "handle_stripe_charge_refunded") {
            if !span.contains("OfferEngagementStatus::Closed") {
                emit(
                    ctx,
                    findings,
                    "WEBHOOK-POST-SETTLEMENT-REFUND-CLOSURE-001",
                    Severity::Critical,
                    "handle_stripe_charge_refunded must close funded engagements terminally (Closed)",
                );
                return;
            }
        }
    }
}

fn check_headers_and_crm_r161_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shared-lib/src/security-headers.ts")
        || ctx.norm.contains("r161_fc/sec_headers.ts"))
        && (js.contains("!domain.includes('localhost')")
            || !js.contains("resolveTrustedSiteDomain"))
    {
        emit(
            ctx,
            findings,
            "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001",
            Severity::Critical,
            "security-headers.ts must use exact loopback parsing and resolveTrustedSiteDomain",
        );
        return;
    }

    if ctx.norm.ends_with("/proxy.ts")
        && ctx.norm.contains("apps/product/website/")
        && !js.contains("resolveTrustedSiteDomain")
    {
        emit(
            ctx,
            findings,
            "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001",
            Severity::Critical,
            "Website proxy.ts must pin request Host via resolveTrustedSiteDomain",
        );
        return;
    }

    let in_crm = ctx
        .norm
        .ends_with("enrich-satellite-fire.logic-function.ts")
        || ctx
            .norm
            .ends_with("enrich-treasury-fiscal.logic-function.ts")
        || ctx.norm.ends_with("fec-auth.ts")
        || ctx.norm.ends_with("x-search.logic-function.ts")
        || ctx.norm.ends_with("x-user-tweets.logic-function.ts")
        || ctx.norm.contains("r161_fc/crm_bounds.ts");
    if in_crm
        && (js.contains("/VIIRS_NOAA20_NRT/${bbox}/${dateRange}/${apiKey}")
            || js.contains("api_key=${key}")
            || js.contains("fiscal_service/${endpoint}?sort=-record_date&limit=1")
            || js.contains("search/recent?query=${encodeURIComponent(searchQuery)}&max_results=${Math.min(limit, 10)}")
            || js.contains("/tweets?max_results=${Math.min(limit, 10)}"))
    {
        emit(
            ctx,
            findings,
            "CRM-FIRMS-TREASURY-ODATA-AND-X-BOUNDS-001",
            Severity::High,
            "CRM tools must enforce canonical FIRMS/Treasury/X parameter bounds and key encoding",
        );
    }
}
