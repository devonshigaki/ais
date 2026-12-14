use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round150_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("infra/cloudflare/worker/src/index.js")
            || ctx.norm.contains("r150_fc/edge_worker.js"))
    {
        check_edge_xrealip_r150_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_marketplace_dest_refund_offer_r150_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_pipeline_liveness_r150_fc(ctx, prod, findings);
        check_gametheory_gdp_tautologies_r150_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_marketplace_dest_refund_offer_r150_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001";
    if ctx.norm.ends_with("routes/stripe_connect/handlers.rs")
        || ctx.norm.ends_with("routes/payments/handlers/core/api.rs")
        || ctx.norm.contains("r150_fc/marketplace_pay.rs")
    {
        for name in ["process_marketplace_payment", "process_payment"] {
            for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, name) {
                if !span.contains("validate_marketplace_payment_target") {
                    emit(
                        ctx,
                        findings,
                        rule,
                        Severity::Critical,
                        "Marketplace payment handlers must validate USD currency and registered destination provider accounts",
                    );
                    return;
                }
            }
        }
        for span in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "process_marketplace_refund")
        {
            if !span.contains("verify_marketplace_refund_access") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "Marketplace refund handler must enforce admin or owning-provider verification via verify_marketplace_refund_access",
                );
                return;
            }
        }
    }

    if ctx.norm.ends_with("routes/provider_offers/handlers.rs")
        || ctx.norm.contains("r150_fc/provider_offers.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "create_provider_offer")
        {
            if !span.contains("is_provider_or_admin") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "create_provider_offer must enforce is_provider_or_admin role guard",
                );
                return;
            }
        }
    }
}

fn check_edge_xrealip_r150_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if !src.contains("headers.delete(\"X-Real-IP\")") {
        emit(
            ctx,
            findings,
            "EDGE-WORKER-XREALIP-SCRUB-001",
            Severity::High,
            "Cloudflare edge worker must unconditionally delete client-supplied X-Real-IP before origin forwarding",
        );
    }
}

fn check_sim_pipeline_liveness_r150_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-ECONOMICS-MEANING-PSI-PIPELINE-LIVENESS-001";
    if ctx.norm.ends_with("sim-core/src/agent/cognition.rs")
        || ctx.norm.contains("r150_fc/cognition.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "update_psi_from_alignment") {
            if span.matches("DOMAIN_DOCAS").count() > 1 {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "Agent::update_psi_from_alignment must not duplicate DOMAIN_DOCAS into psi_fin",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("sim-core/src/simulation/economics.rs")
        || ctx.norm.contains("r150_fc/sim_econ.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "update_agent_economics") {
            if !span.contains("compute_default_probability") || !span.contains("update_income") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "Simulation::update_agent_economics must invoke compute_default_probability and update_income",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("sim-core/src/simulation/mod.rs")
        || ctx.norm.contains("r150_fc/sim_mod.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "step") {
            if !span.contains("trust_history")
                || !span.contains("meaning_state")
                || !span.contains("refresh_cross_domain_psi")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "Simulation::step must update trust_history, meaning_state, and refresh_cross_domain_psi",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("sim-runner/src/experiment/types.rs")
        || ctx.norm.contains("r150_fc/exp_types.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "for_experiment") {
            if !span.contains("\"GameTheory\"")
                || !span.contains("\"TFP\"")
                || !span.contains("\"Meaning\"")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "ExperimentConfig::for_experiment must configure domain toggles for GameTheory, TFP, and Meaning",
                );
                return;
            }
        }
    }
}

fn check_gametheory_gdp_tautologies_r150_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("experiment/extractors_social.rs")
        || ctx.norm.contains("r150_fc/extractors_social.rs");
    if !is_target {
        return;
    }
    let bad = prod.contains("trust * bond * 100.0")
        || prod.contains("0.4 + 0.2 * trust")
        || prod.contains("Strategy::from_trust");
    if bad {
        emit(
            ctx,
            findings,
            "BIOSTAT-NO-GAMETHEORY-OR-GDP-SCALE-TAUTOLOGY-001",
            Severity::Critical,
            "Economics and GameTheory extractors must not use deterministic trust-to-offer/cooperation tautologies or uncalibrated 100x GDP scaling",
        );
    }
}
