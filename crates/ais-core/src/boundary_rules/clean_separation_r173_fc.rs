use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round173_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }

    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        check_infra_ci_extracted_sim_r173(ctx, findings);
        check_entitlements_associated_domains_r173(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        if super::should_ignore_fc_path(&ctx.norm, false) {
            return;
        }
        check_data_request_escrow_replay_r173(ctx, prod, findings);
        check_pilot_calibration_engine_r173(ctx, prod, findings);
        check_well_known_passkey_multicert_r173(ctx, prod, findings);
    }

    if ctx.pallets.contains(&PalletKind::Research) {
        check_sim_calibration_digest_r173(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_infra_ci_extracted_sim_r173(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_ci_cfg = ctx.norm.ends_with("cloudbuild/cloudbuild.yaml")
        || ctx.norm.ends_with("cloudbuild/cloudbuild-pr-checks.yaml")
        || ctx
            .norm
            .ends_with("cloudbuild/triggers/unified-trigger.yaml")
        || ctx.norm.contains("r173_fc/cloudbuild.yaml");
    if is_ci_cfg {
        let extracted_app = ["apps/", "product/", "simulator"].concat();
        if ctx.raw.contains("Dockerfile.simulator")
            || ctx.raw.contains("Dockerfile.sim-service")
            || ctx.raw.contains("Dockerfile.agent-bridge")
            || ctx.raw.contains("testnet-agent-bridge/Dockerfile")
            || ctx.raw.contains("sim-determinism-check")
            || ctx.raw.contains("crates/sim-")
            || ctx.raw.contains(&extracted_app)
        {
            emit(
                ctx,
                findings,
                "CLEAN-SEPARATION-INFRA-CI-NO-EXTRACTED-SIM-R173-FC-001",
                Severity::High,
                "FreshCredit CI/CloudBuild configs must not reference extracted simulator/agent-bridge build or test targets",
            );
            return;
        }
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if (ctx.norm.ends_with("xtask/src/operations.rs")
            || ctx.norm.contains("r173_fc/operations.rs"))
            && (prod.contains("crates/sim-") || prod.contains("\"sim-service\""))
        {
            emit(
                ctx,
                findings,
                "CLEAN-SEPARATION-INFRA-CI-NO-EXTRACTED-SIM-R173-FC-001",
                Severity::High,
                "xtask operations must not list extracted simulator services as in-repo build/deploy targets",
            );
        }
    }
}

fn check_data_request_escrow_replay_r173(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("domain/data_request.rs")
        || ctx.norm.contains("r173_fc/data_request_domain.rs")
    {
        if prod.contains("PricingMode::Free | PricingMode::BountyToOwner => true")
            || !prod.contains("can_pay_as")
            || !prod.contains("can_fulfill_as")
            || !prod.contains("cents_to_min_usdc_units")
        {
            emit(
                ctx,
                findings,
                "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002",
                Severity::Critical,
                "data_request domain must enforce pre-fulfillment escrow for BountyToOwner, role guards (can_pay_as/can_fulfill_as), and 6-decimal USDC conversion",
            );
        }
        return;
    }
    if ctx.norm.ends_with("db/data_requests.rs") || ctx.norm.contains("r173_fc/data_requests_db.rs")
    {
        if !prod.contains("idx_data_requests_payment_ref_unique")
            || !prod.contains("is_payment_ref_consumed")
            || !prod.contains("cents_to_min_usdc_units")
            || !prod.contains("requester_id !=")
        {
            emit(
                ctx,
                findings,
                "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002",
                Severity::Critical,
                "LibSqlDataRequestRepo must enforce unique payment_ref index, atomic replay consumption, USDC amount check, and requester_id != target_id",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("routes/data_requests/mod.rs")
        || ctx.norm.contains("r173_fc/data_requests_routes.rs"))
        && (!prod.contains("can_pay_as")
            || !prod.contains("can_fulfill_as")
            || !prod.contains("PricingMode::Free"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002",
            Severity::Critical,
            "data_requests routes must reject Free mode on /pay and enforce can_pay_as / can_fulfill_as role separation",
        );
    }
}

fn check_pilot_calibration_engine_r173(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r173_fc/pilot_calib_engine.rs"))
        && (prod.contains("cohort size {k}")
            || prod.contains("(k / 5) * 5")
            || !prod.contains("compute_calibration_bundle_sha256")
            || !prod.contains("fc-dp-calib-v1:"))
    {
        emit(
            ctx,
            findings,
            "PILOT-DP-NO-COUNT-ORACLE-AND-CANONICAL-DIGEST-R173-FC-003",
            Severity::Critical,
            "pilot_calibration must redact exact {k} from sub-threshold errors, emit constant k_min floor, and compute canonical fc-dp-calib-v1 SHA-256",
        );
    }
}

fn check_sim_calibration_digest_r173(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("sim-service/src/live/endpoints.rs")
        || ctx.norm.contains("r173_fc/sim_endpoints.rs"))
        && prod.contains("apply_pilot_calibration_bundle")
        && (!prod.contains("compute_calibration_bundle_sha256")
            || !prod.contains("fc-dp-calib-v1:")
            || prod.contains("!req.content_sha256.is_empty()"))
    {
        emit(
            ctx,
            findings,
            "PILOT-DP-NO-COUNT-ORACLE-AND-CANONICAL-DIGEST-R173-FC-003",
            Severity::Critical,
            "apply_pilot_calibration_bundle must require and recompute canonical fc-dp-calib-v1 SHA-256 digest",
        );
    }
}

fn check_well_known_passkey_multicert_r173(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("router/public.rs") || ctx.norm.contains("r173_fc/public_routes.rs"))
        && prod.contains("android_asset_links")
        && (!prod.contains("common.get_login_creds")
            || !prod.contains("is_valid_sha256_cert_fingerprint")
            || !prod.contains("com.freshcredit.connect.macos"))
    {
        emit(
            ctx,
            findings,
            "NATIVE-WELL-KNOWN-PASSKEY-MULTICERT-AND-ENTITLEMENTS-R173-FC-004",
            Severity::High,
            ".well-known App Links must include common.get_login_creds, validate SHA-256 fingerprints, and include iOS + macOS app IDs",
        );
    }
}

fn check_entitlements_associated_domains_r173(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_ent = ctx.norm.ends_with("FreshCreditConnectDebug.entitlements")
        || ctx.norm.ends_with(
            "macos/FreshCreditConnect/FreshCreditConnect/FreshCreditConnect.entitlements",
        )
        || ctx.norm.contains("r173_fc/debug.entitlements");
    if is_ent && !ctx.raw.contains("com.apple.developer.associated-domains") {
        emit(
            ctx,
            findings,
            "NATIVE-WELL-KNOWN-PASSKEY-MULTICERT-AND-ENTITLEMENTS-R173-FC-004",
            Severity::High,
            "iOS Debug and macOS entitlements must declare com.apple.developer.associated-domains parity",
        );
    }
}
