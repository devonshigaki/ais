use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round170_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_csp_apikey_and_stripe_r170_fc(ctx, prod, findings);
    }

    if is_res {
        check_sim_meta_pi_and_fpmm_r170_fc(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_csp_apikey_and_stripe_r170_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("app/src/middleware/security_headers.rs")
        || ctx.norm.ends_with("api/src/middleware/security_headers.rs")
        || ctx
            .norm
            .ends_with("crates/shared-wiring/src/security_headers.rs")
        || ctx.norm.contains("r170_fc/app_sec_headers.rs"))
        && prod.contains("'unsafe-eval'")
    {
        emit(
            ctx,
            findings,
            "CSP-APP-NO-UNSAFE-EVAL-WASM-ONLY-R170-FC-001",
            Severity::Critical,
            "HTTP security headers must forbid JS 'unsafe-eval' and use 'wasm-unsafe-eval' only when WebAssembly is needed",
        );
        return;
    }

    if (ctx.norm.ends_with("services/staging_records.rs")
        || ctx.norm.contains("r170_fc/staging_rec.rs"))
        && extract_all_rust_fn_spans(prod, None, "lookup_api_key_record")
            .into_iter()
            .any(|b| !b.contains("permissions"))
    {
        emit(
            ctx,
            findings,
            "API-KEY-SCOPE-SANDBOX-AND-STAGING-BOLA-R170-FC-002",
            Severity::Critical,
            "lookup_api_key_record must project api_keys.permissions for least-privilege scope enforcement",
        );
        return;
    }

    if ctx.norm.ends_with("routes/integrations.rs") || ctx.norm.contains("r170_fc/integrations.rs")
    {
        let bad_stage = extract_all_rust_fn_spans(prod, None, "stage_items")
            .into_iter()
            .any(|b| {
                !b.contains("write:integrations")
                    || (!b.contains("can_provider_stage_for_user")
                        && !b.contains("authorize_write_stage_target"))
            });
        let bad_helper = extract_all_rust_fn_spans(prod, None, "authorize_write_stage_target")
            .into_iter()
            .any(|b| !b.contains("can_provider_stage_for_user"));
        if bad_stage || bad_helper {
            emit(
                ctx,
                findings,
                "API-KEY-SCOPE-SANDBOX-AND-STAGING-BOLA-R170-FC-002",
                Severity::Critical,
                "POST /v1/integrations/staged-items must enforce production write:integrations scope and cross-user authorization",
            );
            return;
        }
    }

    if ctx.norm.ends_with("payment_webhook_handler/impls.rs")
        || ctx.norm.ends_with("webhook_processor_providers.rs")
        || ctx.norm.contains("r170_fc/stripe_outbox.rs")
    {
        let bad_disp = extract_all_rust_fn_spans(prod, None, "process_stripe_dispute_closed_event")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "handle_dispute_closed",
            ))
            .any(|b| !b.contains("stripe_dispute_closed_action"));
        let bad_ref = extract_all_rust_fn_spans(prod, None, "process_stripe_refund_event")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "handle_charge_refunded",
            ))
            .any(|b| {
                !b.contains("stripe_charge_refund_admitted")
                    || b.contains("status NOT IN ('Refunded', 'Disputed')")
            });
        if bad_disp || bad_ref {
            emit(
                ctx,
                findings,
                "STRIPE-OUTBOX-SYNC-DISPUTE-AND-REFUND-SSOT-R170-FC-003",
                Severity::Critical,
                "Sync and outbox Stripe dispute/refund handlers must delegate to canonical stripe_dispute_closed_action and stripe_charge_refund_admitted",
            );
        }
    }
}

fn check_sim_meta_pi_and_fpmm_r170_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("validation/meta/comparison.rs")
        || ctx.norm.contains("r170_fc/meta_comp.rs"))
        && extract_all_rust_fn_spans(prod, None, "check_prediction_interval")
            .into_iter()
            .any(|b| b.contains(", 1.0)") || !b.contains("sim_meta.k >= 3"))
    {
        emit(
            ctx,
            findings,
            "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004",
            Severity::High,
            "check_prediction_interval must enforce k >= 3 with df = k - 2 for random-effects models instead of df = 1.0 Cauchy fallback",
        );
        return;
    }

    if (ctx.norm.ends_with("prediction_market/amm.rs") || ctx.norm.contains("r170_fc/pm_amm.rs"))
        && extract_all_rust_fn_spans(prod, None, "buy_yes")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "buy_no"))
            .any(|b| !b.contains("minted"))
    {
        emit(
            ctx,
            findings,
            "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004",
            Severity::High,
            "ConstantProductAMM buy_yes/buy_no must include FPMM complete-set minting so marginal share price converges to implied probability",
        );
        return;
    }

    if (ctx.norm.ends_with("prediction_market/market.rs")
        || ctx.norm.contains("r170_fc/pm_market.rs"))
        && extract_all_rust_fn_spans(prod, None, "place_market_order")
            .into_iter()
            .any(|b| !b.contains("Side::Sell"))
    {
        emit(
            ctx,
            findings,
            "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004",
            Severity::High,
            "Market::place_market_order must normalize Short entry_price into canonical YES-probability coordinates",
        );
    }
}
