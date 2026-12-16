use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round163_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_r163_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_mcp_and_vote_r163_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_ratelimit_and_cloudfn_r163_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sim_r163_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("validation/cross_validation/metrics.rs")
        || ctx.norm.contains("r163_fc/cv_metrics.rs"))
        && (prod.contains("(1.0 - (ss_res / ss_tot)).min(1.0)")
            || prod.contains("(1.0 - (var_res / var_tot)).min(1.0)"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
            Severity::High,
            "RegressionMetrics r2/explained_variance must L_inf-equilibrate and never pass NaN into .min(1.0)",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/power/calculator.rs")
        || ctx.norm.contains("r163_fc/power_calc.rs"))
        && (prod.contains("(chi2 / df1).max(0.01)")
            || !prod.contains("noncentral_f_cdf")
            || !prod.contains("noncentral_chi_square_cdf"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
            Severity::High,
            "PowerCalculator must use exact incomplete-beta/gamma quantiles and Poisson-mixture non-central CDFs",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("validation/cross_validation/splitter.rs")
        || ctx.norm.contains("r163_fc/cv_split.rs"))
        && extract_all_rust_fn_spans(prod, Some("Splitter"), "split")
            .into_iter()
            .any(|b| b.contains("let k = self.n_splits.min(n);") && !b.contains("n < 2"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
            Severity::High,
            "KFold::split must require n >= 2 and n_splits >= 2 to prevent empty training partitions",
        );
        return;
    }

    if (ctx.norm.ends_with("crates/sim-core/src/stats.rs")
        || ctx.norm.contains("r163_fc/sim_stats.rs"))
        && (prod.contains("detect_outliers(&clean_values)")
            || prod.contains("detect_outliers_zscore(&clean_values"))
    {
        emit(
            ctx,
            findings,
            "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
            Severity::High,
            "DataQualityReport::from_data must pass raw values (not &clean_values) to preserve caller outlier indices",
        );
    }
}

fn check_mcp_and_vote_r163_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("apps/product/mcp/src/main.rs")
        || ctx.norm.contains("r163_fc/mcp_main.rs"))
        && (extract_all_rust_fn_spans(prod, None, "health_handler")
            .into_iter()
            .any(|b| b.contains("CARGO_PKG_VERSION"))
            || !prod.contains("X_CONTENT_TYPE_OPTIONS"))
    {
        emit(
            ctx,
            findings,
            "WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001",
            Severity::High,
            "MCP router must attach defensive security response headers and omit CARGO_PKG_VERSION from /health",
        );
        return;
    }

    if ctx
        .norm
        .ends_with("apps/service/vote/src/handlers/profiles.rs")
        || ctx
            .norm
            .ends_with("apps/service/vote/src/handlers/sessions.rs")
        || ctx.norm.contains("r163_fc/vote_handlers.rs")
    {
        for fn_name in [
            "list_cards",
            "get_card",
            "list_teams",
            "get_complementary_pairing",
            "list_dots",
            "calculate_result",
            "list_sessions",
        ] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !span.contains("verify_vote_state_auth")
                    && !span.contains("verify_vote_auth_with")
                {
                    emit(
                        ctx,
                        findings,
                        "VOTE-API-READ-AUTH-PARITY-001",
                        Severity::Critical,
                        "Every vote /api/* read handler must enforce verify_vote_state_auth / verify_vote_auth_with parity",
                    );
                    return;
                }
            }
        }
    }
}

fn check_ratelimit_and_cloudfn_r163_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("shared-lib/src/rate-limiter.ts")
        || ctx.norm.contains("r163_fc/rate_lim.ts"))
        && (js.contains("['ZADD', fullKey")
            || js.contains("return !!process.env.UPSTASH_REDIS_REST_URL;")
            || !js.contains("MAX_MEMORY_ENTRIES"))
    {
        emit(
            ctx,
            findings,
            "WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001",
            Severity::Critical,
            "rate-limiter.ts must require UPSTASH_REDIS_REST_TOKEN, bound MemoryRateLimiter, and claim via atomic Lua EVAL without ZADD on 429",
        );
        return;
    }

    if (ctx.norm.ends_with("cloud-functions/cal-webhook/index.js")
        || ctx.norm.contains("r163_fc/cal_wh.js"))
        && (js.contains("metadata/${roomName}.json")
            || js.contains("error: err.message")
            || js.contains("reason: emailErr.message"))
    {
        emit(
            ctx,
            findings,
            "CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001",
            Severity::High,
            "cal-webhook must sanitize roomName before GCS upload and redact internal err.message/emails from HTTP responses",
        );
        return;
    }

    let in_crm_cf = ctx.norm.contains("apps/service/crm/cloud-functions/")
        && ctx.norm.ends_with("/index.js")
        || ctx.norm.contains("r163_fc/crm_cf.js");
    if in_crm_cf
        && (js.contains("/rest/people/${person.id}")
            || js.contains("error: err.message")
            || js.contains("Twenty CRM ${res.status}: ${text}"))
    {
        emit(
            ctx,
            findings,
            "CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001",
            Severity::High,
            "CRM Cloud Functions must validate/encode Twenty IDs and redact upstream error bodies/err.message",
        );
    }
}
