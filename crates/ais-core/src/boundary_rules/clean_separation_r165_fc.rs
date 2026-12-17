use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round165_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sim_r165_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_crypto_and_transcriber_r165_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_crm_server_r165_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_crypto_and_transcriber_r165_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule_crypto = "MEDIA-RECEIPT-KEY-PARITY-AND-LEN-PREFIXED-MAC-R165-FC-001";
    if (ctx.norm.ends_with("workers/media-processor/src/lib.rs")
        || ctx.norm.contains("r165_fc/worker_lib.rs"))
        && (prod.contains("env_opt(\"MEDIA_RECEIPT_HMAC_SECRET\").map(|s| s.into_bytes())")
            || !prod.contains("decode_receipt_hmac_secret"))
    {
        emit(
            ctx,
            findings,
            rule_crypto,
            Severity::Critical,
            "MediaProcessorConfig::from_env must share decode_receipt_hmac_secret with resolve_hmac_key",
        );
        return;
    }

    if (ctx.norm.ends_with("workers/media-processor/src/receipt.rs")
        || ctx.norm.contains("r165_fc/worker_receipt.rs"))
        && (prod.contains("\"{job_id}|{user_id}|{modality}")
            || !prod.contains("fc-destruction-receipt-v1|"))
    {
        emit(
            ctx,
            findings,
            rule_crypto,
            Severity::Critical,
            "DestructionReceipt canonical MAC message must use length-prefixed domain-separated encoding",
        );
        return;
    }

    if (ctx.norm.ends_with("apps/service/media-gateway/src/lib.rs")
        || ctx.norm.contains("r165_fc/media_lib.rs"))
        && (prod.contains("\"{job_id}|{entity_id}|{modality}\"")
            || !prod.contains("fc-media-hpke-aad-v1|"))
    {
        emit(
            ctx,
            findings,
            rule_crypto,
            Severity::Critical,
            "media-gateway HPKE AAD must use length-prefixed domain-separated encoding",
        );
        return;
    }

    let rule_tr = "MEET-TRANSCRIBER-UTF8-CHUNK-JIBRI-SLUG-AND-ILIKE-R165-FC-003";
    if (ctx.norm.ends_with("meet/transcriber-rs/src/main.rs")
        || ctx.norm.contains("r165_fc/transcriber_main.rs"))
        && (extract_all_rust_fn_spans(prod, None, "chunk_transcript")
            .into_iter()
            .any(|b| !b.contains("max_chars == 0") || !b.contains("end > start"))
            || extract_all_rust_fn_spans(prod, None, "extract_room_from_filename")
                .into_iter()
                .any(|b| !b.contains("is_uuid_prefix")))
    {
        emit(
            ctx,
            findings,
            rule_tr,
            Severity::High,
            "meet-transcriber must guard max_chars==0 / UTF-8 boundaries in chunk_transcript and parse finalize.sh UUID filenames",
        );
        return;
    }

    if (ctx.norm.ends_with("meet/transcriber-rs/src/crm.rs")
        || ctx.norm.contains("r165_fc/transcriber_crm.rs"))
        && !prod.contains("escape_like_pattern")
    {
        emit(
            ctx,
            findings,
            rule_tr,
            Severity::High,
            "meet-transcriber CRM participant lookup must escape ILIKE wildcards before GraphQL query",
        );
    }
}

fn check_crm_server_r165_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("crm/cloud-functions/server.js")
        || ctx.norm.contains("r165_fc/crm_server.js"))
    {
        return;
    }
    if js.contains("const u = new URL(") || !js.contains("X-Content-Type-Options") {
        emit(
            ctx,
            findings,
            "CRM-WEBHOOK-SERVER-SAFE-URL-AND-HEADERS-R165-FC-002",
            Severity::High,
            "CRM webhook server.js must wrap new URL() in try/catch (returning 400) and emit defensive security headers",
        );
    }
}

fn check_sim_r165_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let rule_meta = "SIM-META-SCALE-INVARIANT-WEIGHTS-AND-LL-R165-FC-004";
    if (ctx.norm.ends_with("validation/meta/analysis.rs")
        || ctx.norm.contains("r165_fc/meta_analysis.rs"))
        && (prod.contains("let var_scale = se_scale * se_scale;")
            || prod.contains("let tau_squared = tau_norm * var_scale;")
            || !prod.contains("calculate_model_fit_from_norm"))
    {
        emit(
            ctx,
            findings,
            rule_meta,
            Severity::High,
            "MetaAnalyzer::analyze must compute weights, PI, tau, and model fit without se_scale^2 overflow/underflow or 0*inf NaNs",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/heterogeneity.rs")
        || ctx.norm.contains("r165_fc/meta_het.rs"))
        && prod.contains("tau_squared / (se_scale * se_scale)")
    {
        emit(
            ctx,
            findings,
            rule_meta,
            Severity::High,
            "heterogeneity model-fit must normalize tau_squared without squaring se_scale",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/forest.rs")
        || ctx.norm.contains("r165_fc/meta_forest.rs"))
        && prod.contains(".partial_cmp(")
    {
        emit(
            ctx,
            findings,
            rule_meta,
            Severity::High,
            "ForestPlot must use f64::total_cmp for deterministic total ordering",
        );
        return;
    }

    let rule_sens = "SIM-MORRIS-SOBOL-CI-AND-CV-FOLD-EQUIVARIANCE-R165-FC-005";
    if (ctx.norm.ends_with("validation/sensitivity/morris.rs")
        || ctx.norm.contains("r165_fc/morris.rs"))
        && !prod.contains("max_e")
    {
        emit(
            ctx,
            findings,
            rule_sens,
            Severity::High,
            "MorrisAnalyzer must compute dimensionless elementary-effect steps and L_inf-equilibrated mu*/sigma",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/sensitivity/sobol.rs")
        || ctx.norm.contains("r165_fc/sobol.rs"))
        && (prod.contains("s1_lower.max(0.0)") || prod.contains("st_lower.max(0.0)"))
    {
        emit(
            ctx,
            findings,
            rule_sens,
            Severity::High,
            "SobolAnalyzer bootstrap CIs must clamp both bounds to [0, 1] without inverting negative quantiles",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/sensitivity/types.rs")
        || ctx.norm.contains("r165_fc/sens_types.rs"))
        && prod.contains(".partial_cmp(")
    {
        emit(
            ctx,
            findings,
            rule_sens,
            Severity::High,
            "Sensitivity parameter ranking must use L_inf mean and f64::total_cmp",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/cross_validation/fold.rs")
        || ctx.norm.contains("r165_fc/cv_fold.rs"))
        && extract_all_rust_fn_spans(prod, Some("CrossValidator"), "aggregate_metric_series")
            .into_iter()
            .any(|b| !b.contains("max_abs"))
    {
        emit(
            ctx,
            findings,
            rule_sens,
            Severity::High,
            "CrossValidator::aggregate_metric_series must L_inf-equilibrate fold statistics",
        );
    }
}
