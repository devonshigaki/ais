use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round169_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_dp_clip_and_stripe_pi_r169_fc(ctx, prod, findings);
        }
        check_xss_zero_config_r169_fc(ctx, findings);
    }

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_pna_sse_report_and_neural_r169_fc(ctx, prod, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_dp_clip_and_stripe_pi_r169_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("crates/fl/dp/src/clip.rs") || ctx.norm.contains("r169_fc/dp_clip.rs") {
        let bad_clip = extract_all_rust_fn_spans(prod, None, "l2_clip")
            .into_iter()
            .any(|b| {
                b.contains("(clip / post_norm) as f32")
                    || (!b.contains("step_toward_zero_f32") && !b.contains("next_down"))
            });
        if bad_clip {
            emit(
                ctx,
                findings,
                "DP-CLIP-STRICT-IEEE754-POST-NORM-R169-FC-001",
                Severity::Critical,
                "l2_clip must enforce exact post-clip IEEE-754 f32 norm closure via directed ULP contraction toward zero",
            );
            return;
        }
    }

    if ctx.norm.ends_with("payment_webhook_handler/impls.rs")
        || ctx.norm.ends_with("webhook_processor_providers.rs")
        || ctx.norm.contains("r169_fc/pi_webhook.rs")
    {
        let bad_pi_impl =
            extract_all_rust_fn_spans(prod, None, "validate_payment_intent_succeeded_payload")
                .into_iter()
                .any(|b| {
                    b.contains(".or_else(||")
                        || !b.contains("stripe_payment_intent_succeeded_admitted")
                });
        let bad_pi_sched =
            extract_all_rust_fn_spans(prod, None, "validate_stripe_checkout_session_paid")
                .into_iter()
                .any(|b| {
                    b.contains("payment_intent.succeeded")
                        && (b.contains(".or_else(||")
                            || !b.contains("stripe_payment_intent_succeeded_admitted"))
                });
        if bad_pi_impl || bad_pi_sched {
            emit(
                ctx,
                findings,
                "DP-CLIP-STRICT-IEEE754-POST-NORM-R169-FC-001",
                Severity::Critical,
                "Stripe payment_intent.succeeded validation must delegate fail-closed to stripe_payment_intent_succeeded_admitted without uncaptured amount fallback",
            );
        }
    }
}

fn check_xss_zero_config_r169_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("security_headers.rs") || ctx.norm.contains("r169_fc/sec_headers.rs") {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("\"1; mode=block\"") {
                emit(
                    ctx,
                    findings,
                    "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002",
                    Severity::High,
                    "Rust security header middleware must emit X-XSS-Protection: 0, never legacy 1; mode=block",
                );
                return;
            }
        }
    }

    if (ctx.norm.ends_with("analytics/infra/docker/Caddyfile")
        || ctx.norm.ends_with("infra/nginx/nginx.conf")
        || ctx.norm.ends_with("infra/nginx/website.conf")
        || ctx.norm.contains("r169_fc/proxy_headers.conf"))
        && ctx.raw.contains("1; mode=block")
    {
        emit(
            ctx,
            findings,
            "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002",
            Severity::High,
            "Reverse-proxy Caddy/Nginx configs must set X-XSS-Protection: 0 instead of 1; mode=block",
        );
    }
}

fn check_sim_pna_sse_report_and_neural_r169_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("simulator/src/main.rs") || ctx.norm.contains("r169_fc/sim_main.rs") {
        let unconditional_pna = extract_all_rust_fn_spans(prod, None, "cors_layer")
            .into_iter()
            .any(|b| b.contains("allow_private_network(") && !b.contains("is_hosted"));
        if unconditional_pna || prod.contains("\"1; mode=block\"") {
            emit(
                ctx,
                findings,
                "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002",
                Severity::High,
                "Simulator router must gate AllowPrivateNetwork strictly to non-hosted local development and set X-XSS-Protection: 0",
            );
            return;
        }
    }

    if ctx.norm.ends_with("simulator/src/handlers.rs")
        || ctx.norm.contains("r169_fc/sim_handlers.rs")
    {
        let bad_seg = extract_all_rust_fn_spans(prod, None, "is_valid_path_segment")
            .into_iter()
            .any(|b| !b.contains("seg != \".\""));
        let buffered_sse = extract_all_rust_fn_spans(prod, None, "stream_experiment_progress")
            .into_iter()
            .any(|b| {
                b.contains("read_bounded_text_sim(resp,") && !b.contains("build_sse_response")
            });
        if bad_seg || buffered_sse {
            emit(
                ctx,
                findings,
                "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002",
                Severity::High,
                "Simulator handlers must reject single-dot path segments and stream SSE experiment progress without buffering",
            );
            return;
        }
    }

    if ctx.norm.ends_with("crates/sim-report/src/lib.rs")
        || ctx.norm.contains("r169_fc/sim_report.rs")
    {
        let vacuous_cert =
            extract_all_rust_fn_spans(prod, None, "generate_determinism_certificate")
                .into_iter()
                .any(|b| {
                    !b.contains("checksums.len() >= 2")
                        || !b.contains("seeds.len() == checksums.len()")
                });
        let underflow_pom = extract_all_rust_fn_spans(prod, None, "summarize_pom")
            .into_iter()
            .any(|b| b.contains("total - passed"));
        if vacuous_cert || underflow_pom {
            emit(
                ctx,
                findings,
                "SIM-REPORT-NONVACUOUS-CERT-AND-POM-SAT-R169-FC-003",
                Severity::High,
                "sim-report determinism certificates must require >=2 matching seeds/checksums and saturating POM failed count",
            );
            return;
        }
    }

    if ctx.norm.ends_with("neural/fl_attacks/privacy.rs")
        || ctx.norm.contains("r169_fc/fl_privacy.rs")
    {
        let bad_entropy = extract_all_rust_fn_spans(prod, None, "compute_entropy")
            .into_iter()
            .any(|b| b.contains(".clamp(1e-12, 1.0)") || !b.contains("is_finite()"));
        if bad_entropy {
            emit(
                ctx,
                findings,
                "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004",
                Severity::High,
                "MembershipInferenceAttack::compute_entropy must guard non-finite inputs and use exact 0*ln(0)=0 support",
            );
            return;
        }
    }

    if ctx.norm.ends_with("neural/prediction_market/scoring.rs")
        || ctx.norm.contains("r169_fc/pm_scoring.rs")
    {
        let bad_res = extract_all_rust_fn_spans(prod, None, "resolution")
            .into_iter()
            .any(|b| !b.contains("is_finite()") || b.contains("outcomes.len()"));
        if bad_res {
            emit(
                ctx,
                findings,
                "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004",
                Severity::High,
                "Prediction market scoring rules & Murphy resolution must filter paired finite samples consistently",
            );
            return;
        }
    }

    if ctx.norm.ends_with("neural/prediction_market/amm.rs")
        || ctx.norm.contains("r169_fc/pm_amm.rs")
    {
        let bad_amm = extract_all_rust_fn_spans(prod, None, "cost")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "price"))
            .any(|b| !b.contains("is_finite()"));
        if bad_amm {
            emit(
                ctx,
                findings,
                "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004",
                Severity::High,
                "Prediction market AMM cost/price evaluators must guard non-finite reserves and liquidity parameters",
            );
        }
    }
}
