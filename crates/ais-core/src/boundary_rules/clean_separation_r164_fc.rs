use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round164_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_r164_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_meet_and_media_r164_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_web_forms_r164_fc(ctx, js, findings);
        }
        if ctx.norm.ends_with(".py") {
            check_transcribe_py_r164_fc(ctx, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_meet_and_media_r164_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("apps/service/meet/auth-rs/src/main.rs")
        || ctx.norm.contains("r164_fc/meet_auth.rs")
    {
        let bad_origin = extract_all_rust_fn_spans(prod, None, "is_same_origin_post")
            .into_iter()
            .any(|b| b.contains(".split(':').next()") || !b.contains("parse_origin_host"));
        if bad_origin || !prod.contains("LOGIN_CSP") || !prod.contains("Strict-Transport-Security")
        {
            emit(
                ctx,
                findings,
                "MEET-AUTH-ORIGIN-AUTHORITY-AND-CSP-HSTS-R164-FC-001",
                Severity::High,
                "meet-auth must parse strict RFC 6454 Origin authority (rejecting userinfo '@' and HTTP downgrades) and emit login CSP + HSTS",
            );
            return;
        }
    }

    if ctx.norm.ends_with("apps/service/media-gateway/src/main.rs")
        || ctx.norm.contains("r164_fc/media_gw.rs")
    {
        let evicts_active = extract_all_rust_fn_spans(prod, Some("ReplayGuard"), "claim")
            .into_iter()
            .any(|b| b.contains("min_by_key") && b.contains("map.remove"));
        if evicts_active
            || prod.contains("json!({\"error\": e})")
            || !prod.contains("prevalidate_post_hmac_headers")
            || !prod.contains("MAX_CONCURRENT_CONNS")
        {
            emit(
                ctx,
                findings,
                "MEDIA-GATEWAY-PREAUTH-ADMISSION-AND-REPLAY-R164-FC-002",
                Severity::Critical,
                "media-gateway must enforce pre-body HMAC admission, fail-closed ReplayGuard without active eviction, connection semaphore, and redacted errors",
            );
        }
    }
}

fn check_transcribe_py_r164_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx
        .norm
        .ends_with("apps/service/meet/functions/transcribe/main.py")
        || ctx.norm.contains("r164_fc/transcribe.py"))
    {
        return;
    }
    let raw = ctx.raw;
    if raw.contains("?key={GEMINI_API_KEY}")
        || (raw.contains("def find_person_by_email") && !raw.contains("_escape_like_pattern"))
        || (raw.contains("def transcribe_meeting") && !raw.contains("_is_ignored_internal_object"))
    {
        emit(
            ctx,
            findings,
            "MEET-TRANSCRIBE-HEADER-KEY-AND-ILIKE-EXACT-R164-FC-003",
            Severity::Critical,
            "meet transcribe must pass GEMINI_API_KEY via x-goog-api-key header, escape ILIKE wildcards with exact post-filtering, and skip internal archive/processing prefixes",
        );
    }
}

fn extract_paren_call_body(after_open: &str) -> &str {
    let mut depth = 1usize;
    for (idx, ch) in after_open.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &after_open[..idx];
                }
            }
            _ => {}
        }
    }
    after_open
}

fn check_web_forms_r164_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let is_lead_route = ctx.norm.ends_with("website/shared/lib/contact-handler.ts")
        || ctx.norm.ends_with("/api/calculator-lead/route.ts")
        || ctx.norm.ends_with("/api/launch-signup/route.ts")
        || ctx.norm.ends_with("/api/newsletter-signup/route.ts")
        || ctx.norm.ends_with("/api/partner-application/route.ts")
        || ctx.norm.ends_with("/api/provider-application/route.ts")
        || ctx.norm.contains("r164_fc/web_form.ts");
    if !is_lead_route {
        return;
    }
    let leaks_crm_id = js
        .split("jsonNoStore(")
        .skip(1)
        .chain(js.split("NextResponse.json(").skip(1))
        .any(|chunk| {
            let call = extract_paren_call_body(chunk);
            call.contains("crmId:")
                || call.contains("crmId,")
                || call.contains("noteId,")
                || call.contains("noteId:")
                || call.contains("noteId }")
        });
    let uncached_err = js.contains("NextResponse.json({ error: \"Internal server error\"")
        || js.contains("NextResponse.json(\n      { error: \"Internal server error\"");
    if leaks_crm_id || uncached_err {
        emit(
            ctx,
            findings,
            "WEB-PUBLIC-FORM-NO-CRM-UUID-LEAK-R164-FC-004",
            Severity::High,
            "Public website form routes must omit internal Twenty CRM UUIDs (crmId/noteId) and use jsonNoStore on error responses",
        );
    }
}

fn check_sim_r164_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/sim-core/src/experiments/mod.rs")
        || ctx.norm.contains("r164_fc/exp_mod.rs"))
        && prod.contains("\"./test_output\"")
    {
        emit(
            ctx,
            findings,
            "SIM-EXPERIMENT-QUICK-TEMPDIR-ISOLATION-R164-FC-005",
            Severity::High,
            "ExperimentConfig::quick must use std::env::temp_dir() instead of relative './test_output' to prevent working-tree pollution",
        );
        return;
    }

    if (ctx.norm.ends_with("reproducibility/stability.rs")
        || ctx.norm.contains("r164_fc/stability.rs"))
        && (prod.contains("mean.abs() <= f64::MIN_POSITIVE") || !prod.contains("linf_mean_std_cv"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            Severity::High,
            "StabilityAnalyzer must use L_inf-equilibrated statistics across [1e-300, 1e300]",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/sensitivity/local.rs")
        || ctx.norm.contains("r164_fc/sens_local.rs"))
        && prod.contains(").min(100.0)")
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            Severity::High,
            "LocalSensitivityAnalyzer must guard non-finite outputs instead of passing NaN into .min(100.0)",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/sensitivity/tornado.rs")
        || ctx.norm.contains("r164_fc/sens_tornado.rs"))
        && prod.contains("b.swing.partial_cmp")
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            Severity::High,
            "TornadoDiagram must sanitize non-finite swings and sort via finite_or_zero + total_cmp",
        );
        return;
    }

    if (ctx.norm.ends_with("crates/sim-runner/src/stats.rs")
        || ctx.norm.contains("r164_fc/runner_stats.rs"))
        && (prod.contains("if den > 1e-12") || !prod.contains("max_diff"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            Severity::High,
            "sim-runner stats must use L_inf-equilibrated Gini, Welch-t, and scale-invariant BCa jackknife acceleration",
        );
        return;
    }

    if (ctx.norm.ends_with("crates/sim-core/src/stats/metrics.rs")
        || ctx.norm.contains("r164_fc/core_metrics.rs"))
        && extract_all_rust_fn_spans(prod, None, "pearson_r_f64")
            .into_iter()
            .any(|b| !b.contains("max_x"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            Severity::High,
            "sim-core pearson_r_f64 / pearson_correlation_f64 must L_inf-equilibrate across extreme scales",
        );
    }
}
