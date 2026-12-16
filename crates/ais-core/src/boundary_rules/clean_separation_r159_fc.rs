use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round159_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_power_and_mod3_r159_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_direct_refund_r159_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_sso_and_crm_r159_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sim_power_and_mod3_r159_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_sim = ctx.norm.ends_with("validation/power/effect_size.rs")
        || ctx.norm.ends_with("experiments/pde4b_eeg_criticality.rs")
        || ctx.norm.ends_with("experiments/lambda_universality.rs")
        || ctx.norm.ends_with("experiment/extractors_weather.rs")
        || ctx.norm.contains("r159_fc/sim_power.rs");
    if !in_sim {
        return;
    }

    let has_unit_sd_fallback =
        prod.contains("group1_std.unwrap_or(1.0)") || prod.contains("group2_std.unwrap_or(1.0)");
    let has_mod3_mismatch = prod.contains("let n_per_group = config.n_agents / 3;")
        && prod.contains("(0..config.n_agents)");
    let has_hardcoded_lambda_success = prod.contains("self.generate_figures(&ExperimentResult {")
        && prod.contains("success: true,");

    if has_unit_sd_fallback || has_mod3_mismatch || has_hardcoded_lambda_success {
        emit(
            ctx,
            findings,
            "SIM-EFFECT-SIZE-NO-UNIT-SD-AND-MOD3-001",
            Severity::Critical,
            "Simulation power/experiments must not default missing SDs to 1.0, mismatch 3*n_per_group lengths, or pass hardcoded success:true to generate_figures",
        );
    }
}

fn check_direct_refund_r159_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let in_pay = ctx.norm.ends_with("usecases/payments/mod.rs")
        || ctx.norm.contains("r159_fc/direct_refund.rs");
    if !in_pay {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "refund_payment") {
        if !span.contains("PaymentType::Refund") || !span.contains("calculate_prorated_refund_fee")
        {
            emit(
                ctx,
                findings,
                "PAYMENT-DIRECT-REFUND-CONTRA-ROW-AND-FEE-001",
                Severity::Critical,
                "Direct PaymentService::refund_payment must persist a PaymentType::Refund contra-revenue row and bounded pro-rated fee",
            );
            return;
        }
    }
}

fn check_sso_and_crm_r159_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shared-lib/src/sso.ts") || ctx.norm.contains("r159_fc/sso.ts"))
        && js.contains("validateSAMLResponse")
        && (!js.contains("createVerify")
            || !js.contains("X509Certificate")
            || js.contains("!decoded.includes('SignatureValue')"))
    {
        emit(
            ctx,
            findings,
            "SAML-TS-CRYPTO-SIG-AND-XSW-001",
            Severity::Critical,
            "SSOService::validateSAMLResponse must cryptographically verify RSA-SHA256 XML signatures against pinned X509Certificate and enforce XSW/expiry checks",
        );
        return;
    }

    let in_crm = ctx
        .norm
        .ends_with("enrich-corporate-registry.logic-function.ts")
        || ctx.norm.ends_with("opencorporates-auth.ts")
        || ctx.norm.ends_with("gcp-billing.logic-function.ts")
        || ctx.norm.contains("r159_fc/crm_corp.ts");
    if in_crm
        && (js.contains("/companies/${jurisdiction}/${number}/officers")
            || js.contains("api_token=${token}")
            || js.contains("details: errText")
            || js.contains("error.message || 'Unknown error fetching GCP billing info'"))
    {
        emit(
            ctx,
            findings,
            "CRM-PATH-ENCODE-AND-BILLING-REDACT-001",
            Severity::High,
            "CRM OpenCorporates and GCP Billing logic functions must URL-encode path/token parameters and sanitize error responses",
        );
    }
}
