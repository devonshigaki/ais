use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round168_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_econ_and_stats_r168_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_protocol_dispute_and_csp_r168_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_csp_sri_and_htmx_js_r168_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_protocol_dispute_and_csp_r168_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx
            .norm
            .ends_with("crates/libsql-common/src/cached_factory.rs")
        || ctx.norm.contains("r168_fc/shared_wiring_slug.rs")
    {
        let bad_slug = extract_all_rust_fn_spans(prod, None, "is_valid_sqld_namespace_slug")
            .into_iter()
            .any(|b| !b.contains("b == b'_'") || b.contains("ns.len() <= 63"));
        if bad_slug {
            emit(
                ctx,
                findings,
                "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001",
                Severity::Critical,
                "sqld namespace slug validator must accept 1..=64 [a-zA-Z0-9_-] including usr_<slug> underscores",
            );
            return;
        }
    }

    if ctx.norm.ends_with("payment_webhook_handler/impls.rs")
        || ctx.norm.contains("r168_fc/pay_webhook_impls.rs")
    {
        let missing_warning_closed = extract_all_rust_fn_spans(prod, None, "handle_dispute_closed")
            .into_iter()
            .any(|b| !b.contains("warning_closed") && !b.contains("stripe_dispute_closed_action"));
        if missing_warning_closed {
            emit(
                ctx,
                findings,
                "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001",
                Severity::Critical,
                "handle_dispute_closed must reinstate Completed on both won and warning_closed",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("provider_dashboard/payments.rs")
        || ctx.norm.contains("r168_fc/prov_payments.rs"))
        && (prod.contains("&from_consumer_id[..8.min(")
            || !prod.contains("lost_after_partial_refund"))
    {
        emit(
            ctx,
            findings,
            "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001",
            Severity::Critical,
            "provider_dashboard payments must use UTF-8 char-safe truncation, match lost_after_partial_refund, and clamp SQL LIMIT",
        );
        return;
    }

    if ctx.norm.ends_with("app/src/middleware/security_headers.rs")
        || ctx.norm.contains("r168_fc/sec_headers.rs")
    {
        let dead_cdn = prod.contains("https://unpkg.com")
            || prod.contains("https://cdnjs.cloudflare.com")
            || prod.contains("https://d3js.org")
            || prod.contains("https://esm.run");
        if dead_cdn || !prod.contains("sanitize_env_csp_origin") {
            emit(
                ctx,
                findings,
                "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002",
                Severity::Critical,
                "security_headers.rs must prune dead open-upload CDNs and sanitize env-interpolated CSP origins",
            );
        }
    }
}

fn check_csp_sri_and_htmx_js_r168_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("static/js/htmx-config.js") || ctx.norm.contains("r168_fc/htmx_cfg.js"))
        && !js.contains("allowEval = false")
    {
        emit(
            ctx,
            findings,
            "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002",
            Severity::High,
            "htmx-config.js must set htmx.config.allowEval = false",
        );
        return;
    }

    if (ctx.norm.ends_with("static/js/calculator-pdf.js")
        || ctx.norm.contains("r168_fc/calc_pdf.js"))
        && (!js.contains("s.integrity") || !js.contains("sha384-"))
    {
        emit(
            ctx,
            findings,
            "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002",
            Severity::Critical,
            "calculator-pdf.js must enforce SHA-384 SRI integrity hashes on CDN scripts",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("static/js/pages/consumer-settings-index.html.js")
        || ctx.norm.contains("r168_fc/settings_qr.js"))
        && js.contains("cdn.jsdelivr.net/npm/qrcode")
    {
        emit(
            ctx,
            findings,
            "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002",
            Severity::High,
            "consumer-settings-index.html.js must load same-origin vendored /static/js/qrcode.min.js",
        );
        return;
    }

    if ctx.norm.ends_with("static/js/smoldot-client.js")
        || ctx.norm.contains("r168_fc/smoldot_client.js")
    {
        let cdn_pos = js.find("https://esm.sh/smoldot");
        let local_pos = js.find("/static/js/smoldot.bundle.js");
        if matches!((cdn_pos, local_pos), (Some(c), Some(l)) if c < l) || local_pos.is_none() {
            emit(
                ctx,
                findings,
                "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002",
                Severity::High,
                "smoldot-client.js must prefer same-origin /static/js/smoldot.bundle.js before CDN fallback",
            );
        }
    }
}

fn check_sim_econ_and_stats_r168_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("experiments/economic_model_comparison.rs")
        || ctx.norm.contains("r168_fc/econ_comp.rs")
    {
        let bad_solow = prod.contains("\"solow_r2\": data.iter()");
        let bad_aic = prod.contains("(rss / n).max(1e-12)");
        let bad_r2 = extract_all_rust_fn_spans(prod, None, "r_squared")
            .into_iter()
            .any(|b| b.contains(".clamp(0.0, 1.0)") || b.contains("ss_total <= 1e-12"));
        if bad_solow || bad_aic || bad_r2 {
            emit(
                ctx,
                findings,
                "SIM-ECON-SOLOW-METRIC-SCALE-AIC-AND-R2-R168-FC-003",
                Severity::High,
                "economic_model_comparison must emit scalar solow_r2/mrw_r2, scale-equivariant AIC, and uncensored R²",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("experiments/gdp_prediction.rs")
        || ctx.norm.ends_with("experiments/cultural_quadrants.rs")
        || ctx.norm.ends_with("experiment/extractors.rs")
        || ctx.norm.ends_with("experiment/extractors_social.rs")
        || ctx.norm.ends_with("native-core/src/cognitive.rs")
        || ctx.norm.contains("r168_fc/sim_ols.rs"))
        && (prod.contains("if sxx <= 1e-12")
            || prod.contains("if denominator > 1e-12")
            || prod.contains("if ss_tot > 1e-12"))
    {
        emit(
            ctx,
            findings,
            "SIM-ECON-SOLOW-METRIC-SCALE-AIC-AND-R2-R168-FC-003",
            Severity::High,
            "OLS variance/R² estimators must use scale-relative L_inf floors instead of hardcoded 1e-12",
        );
        return;
    }

    if (ctx.norm.ends_with("crates/sim-core/src/music.rs")
        || ctx.norm.contains("r168_fc/sim_music.rs"))
        && extract_all_rust_fn_spans(prod, None, "point_biserial_correlation")
            .into_iter()
            .any(|b| b.contains("let mut ss_between = 0.0f32;") || !b.contains("cat < 5"))
    {
        emit(
            ctx,
            findings,
            "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004",
            Severity::High,
            "point_biserial_correlation must filter common valid samples (cat < 5) and L_inf-scale in f64",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("experiments/trust_measurement_specification.rs")
        || ctx.norm.contains("r168_fc/sim_icc.rs"))
        && extract_all_rust_fn_spans(prod, None, "calculate_icc")
            .into_iter()
            .any(|b| b.contains("if ms_between + ms_within == 0.0"))
    {
        emit(
            ctx,
            findings,
            "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004",
            Severity::High,
            "calculate_icc must enforce k >= 2, uniform rows, L_inf scaling, and true denominator ms_between + (k-1)*ms_within",
        );
        return;
    }

    if (ctx.norm.ends_with("crates/sim-core/src/heritability.rs")
        || ctx
            .norm
            .ends_with("crates/sim-core/src/psychology/personality.rs")
        || ctx.norm.ends_with("experiments/music_auc_claim.rs"))
        && prod.contains("denominator < 1e-10")
    {
        emit(
            ctx,
            findings,
            "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004",
            Severity::High,
            "heritability/personality/music_auc_claim must delegate Pearson correlation to canonical crate::stats::pearson_correlation_f*",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/bias.rs")
        || ctx.norm.contains("r168_fc/meta_bias_egger.rs"))
        && extract_all_rust_fn_spans(prod, None, "egger_test")
            .into_iter()
            .any(|b| b.contains("let mse = ss_resid /"))
    {
        emit(
            ctx,
            findings,
            "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004",
            Severity::High,
            "egger_test must L_inf-equilibrate precision deviations and residuals to prevent overflow at extreme SEs",
        );
    }
}
