use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round162_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_trimfill_and_funnel_r162_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_bolt_refund_r162_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_web_and_crm_r162_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_trimfill_and_funnel_r162_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("validation/meta/bias.rs") || ctx.norm.contains("r162_fc/meta_bias.rs"))
        && (!prod.contains("duval_tweedie_l0_se") || !prod.contains("trim_and_fill_outcome"))
    {
        emit(
            ctx,
            findings,
            "SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001",
            Severity::High,
            "meta/bias.rs must implement duval_tweedie_l0_se and trim_and_fill_outcome",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/funnel.rs")
        || ctx.norm.contains("r162_fc/meta_funnel.rs"))
        && (prod.contains("1.96 * se") || !prod.contains("trim_and_fill_outcome"))
    {
        emit(
            ctx,
            findings,
            "SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001",
            Severity::High,
            "FunnelPlot must derive CI z from confidence_level and use trim_and_fill_outcome",
        );
    }
}

fn check_bolt_refund_r162_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("routes/webhooks/bolt.rs") || ctx.norm.contains("r162_fc/bolt_wh.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "process_bolt_transaction_event") {
            if !span.contains("handle_bolt_credit_refund_checked")
                || !span.contains("is_bolt_failure_event")
            {
                emit(
                    ctx,
                    findings,
                    "BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001",
                    Severity::Critical,
                    "Bolt webhook must dispatch rejection events and full-refund closure",
                );
                return;
            }
        }
    }

    if ctx
        .norm
        .ends_with("scheduler/src/jobs/webhook_processor_providers.rs")
        || ctx.norm.contains("r162_fc/sched_bolt.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "process_bolt_event") {
            if !span.contains("external_id IN (?2, ?3)")
                || !span.contains("reverse_refunded_engagement_drawdown")
            {
                emit(
                    ctx,
                    findings,
                    "BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001",
                    Severity::Critical,
                    "Scheduler process_bolt_event must match (oid, payment_ref) and close refunds",
                );
                return;
            }
        }
    }
}

fn check_web_and_crm_r162_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("partner-application/route.ts")
        || ctx.norm.ends_with("provider-application/route.ts")
        || ctx.norm.contains("r162_fc/web_form.ts"))
        && js.contains("personResult.error")
    {
        emit(
            ctx,
            findings,
            "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001",
            Severity::High,
            "Website form routes must not reflect raw personResult.error upstream messages",
        );
        return;
    }

    if (ctx.norm.ends_with("sovereign-form-forwarder.ts")
        || ctx.norm.contains("r162_fc/web_fwd.ts"))
        && js.contains("matchesBase(\"freshcredit.ai\")")
    {
        emit(
            ctx,
            findings,
            "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001",
            Severity::High,
            "sovereign-form-forwarder.ts must not trust retired freshcredit.ai domain",
        );
        return;
    }

    if (ctx.norm.ends_with("shared-lib/src/csrf.ts") || ctx.norm.contains("r162_fc/web_csrf.ts"))
        && !js.contains("no-store")
    {
        emit(
            ctx,
            findings,
            "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001",
            Severity::High,
            "csrf.ts must emit Cache-Control: no-store on responses carrying CSRF tokens",
        );
        return;
    }

    let in_crm = ctx.norm.ends_with("google-ads-keywords.logic-function.ts")
        || ctx.norm.ends_with("lob-track-delivery.logic-function.ts")
        || ctx.norm.ends_with("cal-bookings.logic-function.ts")
        || ctx
            .norm
            .ends_with("documenso-list-documents.logic-function.ts")
        || ctx.norm.contains("r162_fc/crm_gaql.ts");
    if in_crm
        && (js.contains("WHERE campaign.id = '${campaignId}'")
            || js.contains("lobApiFetch(`/${type}/${mailId}`")
            || js.contains("${err.slice(0, 200)}")
            || js.contains("${res.status} ${err}"))
    {
        emit(
            ctx,
            findings,
            "CRM-GAQL-PATH-ALLOWLIST-AND-ERROR-BODY-REDACT-001",
            Severity::High,
            "CRM tools must validate GAQL/path parameters and redact upstream error bodies",
        );
    }
}
