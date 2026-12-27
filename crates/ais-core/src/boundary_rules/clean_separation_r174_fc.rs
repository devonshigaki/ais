use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round174_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }

    check_non_rust_r174_fc(ctx, findings);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_sim_module_proxy_r174(ctx, prod, findings);
    check_pilot_dp_safe_get_r174(ctx, prod, findings);
    check_data_requests_verified_share_r174(ctx, prod, findings);
    check_perf_leaks_and_wellknown_cache_r174(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_non_rust_r174_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("templates/shared/data_requests/index.html")
        || ctx.norm.contains("r174_fc/dr_index.html"))
        && !ctx.raw.contains("bounty_to_owner")
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003",
            Severity::High,
            "data_requests portal template must expose bounty_to_owner payment action for requesters",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("macos/FreshCreditConnect/FreshCreditConnect/FreshCreditConnectApp.swift")
        || ctx.norm.contains("r174_fc/macos_app.swift"))
        && (!ctx.raw.contains("onOpenURL")
            || !ctx.raw.contains("NSUserActivityTypeBrowsingWeb")
            || !ctx.raw.contains("pendingDeepLink"))
    {
        emit(
            ctx,
            findings,
            "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004",
            Severity::High,
            "macOS FreshCreditConnectApp must handle onOpenURL, NSUserActivityTypeBrowsingWeb, and pendingDeepLink",
        );
    }
}

fn check_sim_module_proxy_r174(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/simulator_proxy.rs")
        || ctx.norm.contains("r174_fc/simulator_proxy.rs"))
        && (!prod.contains("authorize_module_proxy_request")
            || !prod.contains("extract_connection_header_tokens")
            || !prod.contains("x-api-key")
            || !prod.contains("x-simulator-base-path"))
    {
        emit(
            ctx,
            findings,
            "SIM-MODULE-PROXY-MUTATING-RBAC-AND-RFC9110-CONN-R174-FC-001",
            Severity::Critical,
            "simulator_proxy must enforce authorize_module_proxy_request and RFC 9110 Connection-token + x-api-key stripping",
        );
    }
}

fn check_pilot_dp_safe_get_r174(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("playground/pilot_calibration.rs")
        || ctx.norm.contains("r174_fc/pilot_calib_route.rs")
    {
        let get_spends_dp = extract_all_rust_fn_spans(prod, None, "get_calibration_bundle")
            .into_iter()
            .any(|b| b.contains("step_calibration_atomic"));
        if get_spends_dp
            || !prod.contains("withdraw_calibration_sample")
            || !prod.contains("DEFAULT_CALIBRATION_EPOCH_COOLDOWN_SECS")
        {
            emit(
                ctx,
                findings,
                "PILOT-DP-SAFE-GET-COOLDOWN-AND-CANON-WITHDRAWAL-R174-FC-002",
                Severity::Critical,
                "pilot_calibration GET must never spend DP budget; POST minting must enforce public cooldown and DELETE withdrawal",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("db/pilot_calibration.rs")
        || ctx.norm.contains("r174_fc/pilot_calib_db.rs"))
        && (!prod.contains("pilot_study_enrollment") || !prod.contains("delete_contribution"))
    {
        emit(
            ctx,
            findings,
            "PILOT-DP-SAFE-GET-COOLDOWN-AND-CANON-WITHDRAWAL-R174-FC-002",
            Severity::Critical,
            "LibSqlPilotCalibrationRepo must re-verify active pilot_study_enrollment and support delete_contribution",
        );
    }
}

fn check_data_requests_verified_share_r174(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("routes/data_requests/mod.rs")
        || ctx.norm.contains("r174_fc/data_requests_routes.rs"))
        && (!prod.contains("verify_fulfillment_share_ownership")
            || !prod.contains("reclaim_expired_paid"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003",
            Severity::Critical,
            "data_requests routes must verify share ownership on /fulfill and expose expired paid escrow release",
        );
        return;
    }
    if (ctx.norm.ends_with("db/data_requests.rs")
        || ctx.norm.contains("r174_fc/data_requests_db.rs"))
        && (!prod.contains("verify_fulfillment_share_ownership")
            || !prod.contains("reclaim_expired_paid")
            || !prod.contains("payment_type"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003",
            Severity::Critical,
            "LibSqlDataRequestRepo must verify share ownership, exclude refund rows, and support reclaim_expired_paid",
        );
    }
}

fn check_perf_leaks_and_wellknown_cache_r174(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("shared-wiring/src/vault_keys_cache.rs")
        || ctx.norm.contains("r174_fc/vault_keys_cache.rs"))
        && (prod.contains("(bool, Instant)") || !prod.contains("LruCache"))
    {
        emit(
            ctx,
            findings,
            "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004",
            Severity::High,
            "vault_keys_cache must separate shredded tombstones from active entries using bounded LruCache",
        );
        return;
    }
    if (ctx.norm.ends_with("http-client/src/ssrf_pinned.rs")
        || ctx.norm.contains("r174_fc/ssrf_pinned.rs"))
        && (!prod.contains("sort_unstable") || !prod.contains("DNS_PIN_CACHE"))
    {
        emit(
            ctx,
            findings,
            "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004",
            Severity::High,
            "PinnedSsrfClient must canonicalize SocketAddr ordering and cache validated DNS pins",
        );
        return;
    }
    if (ctx.norm.ends_with("db/p2p_signaling/mod.rs")
        || ctx.norm.contains("r174_fc/p2p_signaling_db.rs"))
        && (!prod.contains("MAX_SIGNALING_MESSAGES_PER_SESSION") || !prod.contains("probe_rows"))
    {
        emit(
            ctx,
            findings,
            "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004",
            Severity::High,
            "LibSqlP2PSignalingRepo must cap signaling messages and avoid write-tx locks on empty polls",
        );
        return;
    }
    if (ctx.norm.ends_with("router/public.rs") || ctx.norm.contains("r174_fc/public_routes.rs"))
        && prod.contains("android_asset_links")
        && !prod.contains("no-store")
    {
        emit(
            ctx,
            findings,
            "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004",
            Severity::High,
            ".well-known App Links 503 responses must emit Cache-Control: no-store",
        );
    }
}
