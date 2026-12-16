use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round160_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_power_groups_r160_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_webhook_dispute_r160_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_csrf_tenant_crm_r160_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_power_groups_r160_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let in_power = ctx.norm.ends_with("validation/power/calculator.rs")
        || ctx.norm.ends_with("validation/power/sample_size.rs")
        || ctx.norm.contains("r160_fc/power_groups.rs");
    if !in_power {
        return;
    }

    if prod.contains("* config.num_groups") || prod.contains(".unwrap_or(100)") {
        emit(
            ctx,
            findings,
            "SIM-POWER-EFFECTIVE-GROUPS-AND-UNCLIPPED-SEARCH-001",
            Severity::High,
            "Power/sample-size calculators must use effective_group_count() and unclipped [min_n, 10000] saturation",
        );
    }
}

fn check_webhook_dispute_r160_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("payment_webhook_handler/impls.rs")
        || ctx.norm.contains("r160_fc/webhook_refund.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "handle_charge_refunded") {
            if !span.contains("delta_refunded") || !span.contains("persist_contra_refund_row") {
                emit(
                    ctx,
                    findings,
                    "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001",
                    Severity::Critical,
                    "handle_charge_refunded must persist delta PaymentType::Refund contra-revenue rows idempotently",
                );
                return;
            }
        }
    }

    if (ctx.norm.ends_with("provider_dashboard/payments.rs")
        || ctx.norm.ends_with("provider/pages/billing_invoices.rs"))
        && !prod.contains("dispute_lost")
    {
        emit(
            ctx,
            findings,
            "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001",
            Severity::Critical,
            "Provider dashboard SQL and billing invoice projection must distinguish and exclude dispute_lost charges",
        );
        return;
    }

    if ctx
        .norm
        .ends_with("scheduler/src/jobs/webhook_processor_providers.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "process_stripe_dispute_closed_event") {
            if !span.contains("dispute_status") {
                emit(
                    ctx,
                    findings,
                    "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001",
                    Severity::Critical,
                    "Scheduler process_stripe_dispute_closed_event must persist dispute_status metadata on lost disputes",
                );
                return;
            }
        }
    }
}

fn check_csrf_tenant_crm_r160_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shared-lib/src/csrf.ts") || ctx.norm.contains("r160_fc/csrf.ts"))
        && (js.contains("searchParams.get('csrf_token')") || js.contains("'/api/n8n-webhook'"))
    {
        emit(
            ctx,
            findings,
            "CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001",
            Severity::Critical,
            "csrf.ts must reject URL query csrf_token fallback and purged /api/n8n-webhook exemptions",
        );
        return;
    }

    if (ctx.norm.ends_with("shared-lib/src/tenant.ts") || ctx.norm.contains("r160_fc/tenant.ts"))
        && !js.contains("AsyncLocalStorage")
    {
        emit(
            ctx,
            findings,
            "CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001",
            Severity::Critical,
            "tenant.ts must isolate per-request tenant context with AsyncLocalStorage instead of a global field",
        );
        return;
    }

    if (ctx.norm.ends_with(".logic-function.ts") || ctx.norm.contains("r160_fc/crm_logic.ts"))
        && (js.contains("/rest/${objectName}")
            || js.contains("return { error: error.message }")
            || js.contains("return { error: err.message }"))
    {
        emit(
            ctx,
            findings,
            "CRM-TWENTY-OBJECT-ALLOWLIST-AND-ERROR-REDACT-001",
            Severity::High,
            "CRM logic functions must allowlist Twenty REST object names and return sanitizeError() instead of raw error.message",
        );
    }
}
