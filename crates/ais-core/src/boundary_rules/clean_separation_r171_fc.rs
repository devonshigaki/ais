use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round171_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_pluggable_sim_proxy_r171(ctx, prod, findings);
    check_satellite_and_vault_lookup_r171(ctx, prod, findings);
    check_calibration_and_p2p_r171(ctx, prod, findings);
    check_perf_tombstone_and_pool_r171(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_pluggable_sim_proxy_r171(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/simulator_proxy.rs")
        || ctx.norm.contains("r171_fc/simulator_proxy.rs"))
        && (!prod.contains("SIM_SERVICE_API_KEY")
            || !prod.contains("sse_streaming_client")
            || !prod.contains("x-accel-buffering"))
    {
        emit(
            ctx,
            findings,
            "SIM-PLUGGABLE-PROXY-AND-SSE-AUTH-R171-FC-001",
            Severity::High,
            "simulator_proxy.rs must inject SIM_SERVICE_API_KEY, use a dedicated >30s SSE client, and emit X-Accel-Buffering: no",
        );
    }
}

fn check_satellite_and_vault_lookup_r171(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("credential_services/verification.rs")
        || ctx.norm.contains("r171_fc/cred_verify.rs"))
        && (prod.contains("generativelanguage.googleapis.com") && prod.contains("?key="))
    {
        emit(
            ctx,
            findings,
            "SATELLITE-GEMINI-HEADER-POSTHOG-AND-VAULT-LOOKUP-R171-FC-002",
            Severity::High,
            "Gemini credential verification must pass x-goog-api-key header instead of ?key= query string",
        );
        return;
    }
    if (ctx.norm.ends_with("db/settings/rest/impls.rs")
        || ctx.norm.contains("r171_fc/settings_impls.rs"))
        && extract_all_rust_fn_spans(prod, None, "get_service_credential_secret")
            .into_iter()
            .any(|b| !b.contains("entra_id"))
    {
        emit(
            ctx,
            findings,
            "SATELLITE-GEMINI-HEADER-POSTHOG-AND-VAULT-LOOKUP-R171-FC-002",
            Severity::High,
            "get_service_credential_secret must resolve users by id, entra_id, and email",
        );
    }
}

fn check_calibration_and_p2p_r171(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r171_fc/pilot_calib.rs"))
        && (!prod.contains("MIN_CALIBRATION_COHORT_K: usize = 25")
            || !prod.contains("irb_consented")
            || !prod.contains("l2_clip"))
    {
        emit(
            ctx,
            findings,
            "PILOT-CALIBRATION-K25-AND-P2P-MONETIZATION-R171-FC-003",
            Severity::Critical,
            "pilot_calibration must enforce k >= 25 anonymity floor, IRB consent, and L2 clipping",
        );
        return;
    }
    if (ctx.norm.ends_with("domain/data_request.rs")
        || ctx.norm.contains("r171_fc/data_request.rs"))
        && (!prod.contains("validate_pricing_and_fee") || !prod.contains("fulfillment_admitted"))
    {
        emit(
            ctx,
            findings,
            "PILOT-CALIBRATION-K25-AND-P2P-MONETIZATION-R171-FC-003",
            Severity::Critical,
            "data_request domain must enforce pricing conservation and payment-gated fulfillment",
        );
    }
}

fn check_perf_tombstone_and_pool_r171(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("shared-wiring/src/vault_keys_cache.rs")
        || ctx.norm.contains("r171_fc/vault_keys_cache.rs"))
        && (!prod.contains("tombstones")
            || extract_all_rust_fn_spans(prod, None, "store_shred_cache")
                .into_iter()
                .any(|b| b.contains("map.clear()")))
    {
        emit(
            ctx,
            findings,
            "PERF-VAULT-SHRED-TOMBSTONE-AND-PINNED-POOL-R171-FC-004",
            Severity::Critical,
            "vault_keys_cache must preserve shredded tombstones across non-shredded capacity evictions",
        );
        return;
    }
    if (ctx.norm.ends_with("http-client/src/ssrf_pinned.rs")
        || ctx.norm.contains("r171_fc/ssrf_pinned.rs"))
        && !prod.contains("pinned_client_cache")
    {
        emit(
            ctx,
            findings,
            "PERF-VAULT-SHRED-TOMBSTONE-AND-PINNED-POOL-R171-FC-004",
            Severity::Medium,
            "PinnedSsrfClient must pool/reuse pinned reqwest::Client instances across repeated hosts",
        );
    }
}
