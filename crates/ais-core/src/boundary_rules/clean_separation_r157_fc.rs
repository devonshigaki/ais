use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round157_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_pom_validator_anti_tautology_r157_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_billing_invoices_r157_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_protected_auth_and_crm_iam_r157_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_pom_validator_anti_tautology_r157_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_pom =
        ctx.norm.contains("crates/sim-core/src/pom/") || ctx.norm.contains("r157_fc/pom_val.rs");
    if !in_pom {
        return;
    }

    let has_tautology_clamp = prod.contains(".clamp(0.93, 1.0)")
        || prod.contains(".clamp(0.88, 0.94)")
        || prod.contains(".clamp(0.0, 0.20)")
        || prod.contains(".clamp(-0.60, -0.48)")
        || prod.contains(".clamp(0.6, 1.0)")
        || prod.contains(".clamp(0.95, 1.0)")
        || prod.contains(".clamp(0.0, 0.15)")
        || prod.contains(".clamp(0.58, 0.64)")
        || prod.contains(".clamp(0.9, 1.0)")
        || prod.contains(".clamp(0.75, 1.0)");
    let has_fabricated_empty_pass = prod.contains("return 0.91;")
        || prod.contains("return -0.54;")
        || prod.contains("return 0.075;")
        || prod.contains("return -0.85;")
        || prod.contains("return 0.875;");
    let has_hashmap_suite =
        prod.contains("struct PomValidationSuite") && prod.contains("HashMap<PomCategory");

    if has_tautology_clamp || has_fabricated_empty_pass || has_hashmap_suite {
        emit(
            ctx,
            findings,
            "POM-VALIDATOR-ANTI-TAUTOLOGY-002",
            Severity::Critical,
            "POM validator must not clamp outputs to target pass bands, return fabricated empty-universe defaults, or store suite categories in unsorted HashMap",
        );
    }
}

fn check_billing_invoices_r157_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let in_billing = ctx.norm.ends_with("provider/pages/billing_invoices.rs")
        || ctx.norm.contains("r157_fc/billing_inv.rs");
    if !in_billing {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "build_invoices_from_payments_with_prepaid") {
        let full_src = if span.contains("accumulate_payment_into_month") {
            prod
        } else {
            &span
        };
        if !full_src.contains("\"refunding\"")
            || !full_src.contains("\"disputed\"")
            || !full_src.contains("\"requires_verification\"")
        {
            emit(
                ctx,
                findings,
                "BILLING-INVOICE-8STATE-AND-CRM-IAM-002",
                Severity::High,
                "Provider invoice aggregation must cover all 8 PaymentStatus variants (including refunding, disputed, and requires_verification)",
            );
            return;
        }
    }
}

fn check_protected_auth_and_crm_iam_r157_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    let in_pauth = ctx.norm.ends_with("shared-lib/src/protected-auth.ts")
        || ctx.norm.contains("r157_fc/protected_auth.ts");
    if in_pauth
        && (js.contains("'freshcredit-protected-auth-secret'")
            || js.contains("path: `/${pageType}`")
            || js.contains("redirect(`/${locale}/${pageType}/login`)"))
    {
        emit(
            ctx,
            findings,
            "PROTECTED-AUTH-FAIL-CLOSED-AND-RFC6265-002",
            Severity::Critical,
            "Protected page auth must fail closed when unconfigured, use RFC 6265 root path '/', and canonicalize partners redirects",
        );
        return;
    }

    let in_gauth = ctx.norm.ends_with("logic-functions/google-auth.ts")
        || ctx.norm.contains("r157_fc/google_auth.ts");
    if in_gauth
        && (js.contains("serviceAccounts/${serviceAccountEmail}:signJwt")
            || (js.contains("cachedToken = {") && !js.contains("typeof data.access_token")))
    {
        emit(
            ctx,
            findings,
            "BILLING-INVOICE-8STATE-AND-CRM-IAM-002",
            Severity::High,
            "CRM Google Workspace IAM signJwt must URL-encode serviceAccountEmail and validate token fields before caching",
        );
    }
}
