use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round175_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }

    check_non_rust_r175_fc(ctx, findings);

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_pilot_unbiased_r175(ctx, prod, findings);
    check_provider_cred_bola_and_wire_r175(ctx, prod, findings);
    check_sim_eval_proxy_r175(ctx, prod, findings);
    check_perf_bounds_r175(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_non_rust_r175_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("static/js/pilot-lab-page.js")
        || ctx.norm.contains("r175_fc/pilot_lab_page.js"))
        && !ctx.raw.contains("/api/v1/pilot/calibration-contribute")
    {
        emit(
            ctx,
            findings,
            "PILOT-UNBIASED-DP-PRIORS-AND-SHRUNK-Z-R175-FC-001",
            Severity::High,
            "pilot-lab-page.js must wire IRB-gated /api/v1/pilot/calibration-contribute POST/DELETE",
        );
        return;
    }
    if (ctx.norm.ends_with("templates/playground/simulator.html")
        || ctx.norm.contains("r175_fc/simulator.html"))
        && !ctx.raw.contains("sim-offline-banner")
    {
        emit(
            ctx,
            findings,
            "SIM-MODULE-TELEMETRY-EVAL-AND-DEPLOY-R175-FC-003",
            Severity::High,
            "simulator.html must provide an offline health probe and retry banner",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("native/android/app/src/main/AndroidManifest.xml")
        || ctx.norm.contains("r175_fc/AndroidManifest.xml"))
        && (!ctx.raw.contains("READ_HEALTH_DATA_HISTORY")
            || !ctx.raw.contains("ACTION_SHOW_PERMISSIONS_RATIONALE")
            || !ctx.raw.contains("/embed/connect"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004",
            Severity::High,
            "AndroidManifest.xml must declare READ_HEALTH_DATA_HISTORY, ACTION_SHOW_PERMISSIONS_RATIONALE, and /embed/connect",
        );
    }
}

fn check_pilot_unbiased_r175(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r175_fc/pilot_calib_engine.rs")
    {
        let uses_abs_bias =
            extract_all_rust_fn_spans(prod, None, "compute_dp_docas_means_and_priors")
                .into_iter()
                .any(|b| b.contains("avg_stress.abs()") || b.contains("dp_docas_means[1].abs()"));
        if uses_abs_bias || !prod.contains("derive_shrunk_docas_z_vector") {
            emit(
                ctx,
                findings,
                "PILOT-UNBIASED-DP-PRIORS-AND-SHRUNK-Z-R175-FC-001",
                Severity::Critical,
                "pilot_calibration must use signed linear priors (no .abs() Jensen bias) and derive_shrunk_docas_z_vector",
            );
        }
    }
}

fn check_provider_cred_bola_and_wire_r175(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("db/settings/mod.rs") || ctx.norm.contains("r175_fc/settings_db.rs"))
        && prod.contains("DELETE FROM api_keys WHERE id = ?")
    {
        emit(
            ctx,
            findings,
            "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002",
            Severity::Critical,
            "LibSqlSettingsRepo CrudRepository::delete must not execute unscoped DELETE FROM api_keys",
        );
        return;
    }
    if (ctx.norm.ends_with("provider/actions/credentials.rs")
        || ctx.norm.contains("r175_fc/provider_creds.rs"))
        && (!prod.contains("record_provider_credential_did_and_hash")
            || !prod.contains("delete_api_key"))
    {
        emit(
            ctx,
            findings,
            "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002",
            Severity::Critical,
            "provider credentials must bind vault_credentials DID + approval hash and owner-scoped delete_api_key",
        );
        return;
    }
    if (ctx.norm.ends_with("service_capabilities/wire_comms.rs")
        || ctx.norm.contains("r175_fc/wire_comms.rs"))
        && prod.contains("posthog")
        && !prod.contains("i.posthog.com")
    {
        emit(
            ctx,
            findings,
            "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002",
            Severity::High,
            "wire_comms PostHog phc_ capture requests must normalize app/us/eu hosts to *.i.posthog.com",
        );
    }
}

fn check_sim_eval_proxy_r175(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/simulator_proxy.rs")
        || ctx.norm.contains("r175_fc/simulator_proxy.rs"))
        && prod.contains("authorize_module_proxy_request")
        && !prod.contains("api/validate")
    {
        emit(
            ctx,
            findings,
            "SIM-MODULE-TELEMETRY-EVAL-AND-DEPLOY-R175-FC-003",
            Severity::High,
            "simulator_proxy must allow stateless POST /api/validate & /api/batteries/:id/evaluate for authenticated callers",
        );
    }
}

fn check_perf_bounds_r175(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("audit_logger/filters.rs")
        || ctx.norm.contains("r175_fc/audit_filters.rs"))
        && !prod.contains("MAX_TRACKED_USERS")
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004",
            Severity::High,
            "AccessTracker must enforce MAX_TRACKED_USERS across accesses, ips, and resource_types maps",
        );
        return;
    }
    if (ctx.norm.ends_with("services/outbox_relay.rs")
        || ctx.norm.contains("r175_fc/outbox_relay.rs"))
        && prod.contains("connect_hardened(&")
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004",
            Severity::High,
            "outbox_relay must acquire pooled connections via ConnectionPool rather than connect_hardened",
        );
        return;
    }
    if (ctx.norm.ends_with("sso/src/saml/response/mod.rs")
        || ctx.norm.contains("r175_fc/saml_response.rs"))
        && !prod.contains("MAX_CONSUMED_ASSERTIONS")
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004",
            Severity::High,
            "SamlProvider fallback consumed_assertions map must enforce MAX_CONSUMED_ASSERTIONS cap",
        );
    }
}
