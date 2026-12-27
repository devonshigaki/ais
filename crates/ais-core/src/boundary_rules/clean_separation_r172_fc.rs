use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round172_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_sim_proxy_boundary_r172(ctx, prod, findings);
    check_data_request_settlement_gdpr_r172(ctx, prod, findings);
    check_pilot_dp_signal_and_atomic_odo_r172(ctx, prod, findings);
    check_applinks_and_fifo_tombstones_r172(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sim_proxy_boundary_r172(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/simulator_proxy.rs")
        || ctx.norm.contains("r172_fc/simulator_proxy.rs"))
        && (!prod.contains("is_admin()")
            || !prod.contains("content-length")
            || !prod.contains("%252e"))
    {
        emit(
            ctx,
            findings,
            "SIM-PROXY-BOUNDARY-AND-VISUAL-TARGET-R172-FC-001",
            Severity::High,
            "simulator_proxy.rs must gate /api/* to admins, strip hop-by-hop headers (content-length), and block %252e traversal",
        );
        return;
    }
    if (ctx.norm.ends_with("logout/handlers.rs") || ctx.norm.contains("r172_fc/logout_handlers.rs"))
        && prod.contains("SIM_SERVICE_URL")
        && !prod.contains("is_hosted")
    {
        emit(
            ctx,
            findings,
            "SIM-PROXY-BOUNDARY-AND-VISUAL-TARGET-R172-FC-001",
            Severity::High,
            "pause_simulator_on_logout must never fall back to http://localhost in hosted environments",
        );
    }
}

fn check_data_request_settlement_gdpr_r172(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("routes/data_requests/mod.rs")
        || ctx.norm.contains("r172_fc/data_requests_routes.rs"))
        && (prod.contains("target_id.is_some() && rec.target_email.is_some()")
            || !prod.contains("verify_payment_settlement")
            || !prod.contains("no-store"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002",
            Severity::Critical,
            "data_requests routes must enforce || participant check, verified payment settlement, and no-store on bearer landings",
        );
        return;
    }
    if (ctx.norm.ends_with("db/data_requests.rs")
        || ctx.norm.contains("r172_fc/data_requests_db.rs"))
        && !prod.contains("expires_at >")
        && !prod.contains("datetime(expires_at) >")
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002",
            Severity::Critical,
            "LibSqlDataRequestRepo mark_paid and mark_fulfilled must enforce expires_at > ?now in SQL",
        );
        return;
    }
    if (ctx.norm.ends_with("shared-wiring/src/gdpr_erasure.rs")
        || ctx.norm.contains("r172_fc/gdpr_erasure.rs"))
        && (!prod.contains("data_requests") || !prod.contains("pilot_calibration_contributions"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002",
            Severity::Critical,
            "SHARED_USER_ERASE_SQL must cover data_requests and pilot_calibration_contributions",
        );
    }
}

fn check_pilot_dp_signal_and_atomic_odo_r172(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r172_fc/pilot_calib_engine.rs"))
        && (!prod.contains("add_gaussian_noise_bounded")
            || !prod.contains("CALIBRATION_SENSITIVITY_FLOOR"))
    {
        emit(
            ctx,
            findings,
            "PILOT-DP-UNCLIPPED-MEAN-DIM5-AND-ATOMIC-ODO-R172-FC-003",
            Severity::Critical,
            "pilot_calibration engine must use add_gaussian_noise_bounded with fixed CALIBRATION_SENSITIVITY_FLOOR (not l2_clip to 2/k)",
        );
        return;
    }
    if (ctx.norm.ends_with("playground/pilot_calibration.rs")
        || ctx.norm.contains("r172_fc/pilot_calib_route.rs"))
        && (!prod.contains("step_calibration_atomic") || !prod.contains("is_admin"))
    {
        emit(
            ctx,
            findings,
            "PILOT-DP-UNCLIPPED-MEAN-DIM5-AND-ATOMIC-ODO-R172-FC-003",
            Severity::Critical,
            "get_calibration_bundle must gate odometer stepping to service-key/admin inside TransactionBehavior::Immediate",
        );
    }
}

fn check_applinks_and_fifo_tombstones_r172(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("router/public.rs") || ctx.norm.contains("r172_fc/public_routes.rs"))
        && prod.contains("apple_app_site_association")
        && !prod.contains("SERVICE_UNAVAILABLE")
    {
        emit(
            ctx,
            findings,
            "NATIVE-APPLINKS-ROUTING-AND-FIFO-TOMBSTONES-R172-FC-004",
            Severity::High,
            ".well-known App Links handlers must fail closed (503) in hosted mode when Team ID or SHA-256 cert fingerprint is unset",
        );
        return;
    }
    if (ctx.norm.ends_with("shared-wiring/src/vault_keys_cache.rs")
        || ctx.norm.contains("r172_fc/vault_keys_cache.rs"))
        && (prod.contains("tombstones.clear()") || !prod.contains("tombstone_order"))
    {
        emit(
            ctx,
            findings,
            "NATIVE-APPLINKS-ROUTING-AND-FIFO-TOMBSTONES-R172-FC-004",
            Severity::High,
            "vault_keys_cache must use bounded FIFO tombstone eviction (tombstone_order) and never tombstones.clear()",
        );
    }
}
