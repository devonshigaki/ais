use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round200_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_mobile_cancel_r200(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_pool_and_handle_r200(ctx, prod, findings) {
        return;
    }
    check_dp_and_ddl_r200(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_mobile_cancel_r200(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("Capabilities/Home/HomeKitManager.swift")
        || ctx.norm.contains("r200_fc/HomeKitManager.swift"))
        && raw.contains("func readSensor(")
        && !raw.contains("onCancel:")
    {
        emit(ctx, findings, "MOB-CANCEL-R200-FC-004", Severity::High, "HomeKitManager readSensor must cancel pending BLE read inside withTaskCancellationHandler");
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Environment/EnvironmentSensorManager.swift")
        || ctx.norm.contains("r200_fc/EnvironmentSensorManager.swift"))
        && raw.contains("func sampleBarometerHpa")
        && (!raw.contains("withTaskCancellationHandler")
            || (!raw.contains("defer { session.stopRunning() }")
                && !raw.contains("defer { stopSessionOnce() }")))
    {
        emit(ctx, findings, "MOB-CANCEL-R200-FC-004", Severity::High, "EnvironmentSensorManager must cancel CMAltimeter and stop AVCaptureSession on cancellation");
        return true;
    }
    if (ctx.norm.ends_with("BiometricAuthManager.kt")
        || ctx.norm.contains("r200_fc/BiometricAuthManager.kt"))
        && raw.contains("fun biometricLock(")
        && !raw.contains("cancelAuthentication()")
    {
        emit(ctx, findings, "MOB-CANCEL-R200-FC-004", Severity::High, "BiometricAuthManager biometricLock must invoke prompt.cancelAuthentication() on cancellation");
        return true;
    }
    if (ctx.norm.ends_with("static/js/plaid-popup.js")
        || ctx.norm.contains("r200_fc/plaid-popup.js"))
        && raw.contains("function openPlaidPopup")
        && !raw.contains("activePlaidPopupCleanup")
    {
        emit(
            ctx,
            findings,
            "MOB-CANCEL-R200-FC-004",
            Severity::High,
            "plaid-popup.js must enforce singleton activePlaidPopupCleanup teardown",
        );
        return true;
    }
    false
}

fn check_pool_and_handle_r200(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("app/src/services/turso_platform.rs")
        || ctx.norm.contains("r200_fc/turso_platform.rs"))
        && prod.contains("struct TursoPlatformClient")
        && (!prod.contains("fetch_existing_database_hostname")
            || !prod.contains("provision_user_database_with_shared_db"))
    {
        emit(ctx, findings, "POOL-SPLIT-PROVISION-R200-FC-001", Severity::Critical, "TursoPlatformClient must consolidate Hostname GET and use split-lease provision_user_database_with_shared_db");
        return true;
    }
    if (ctx.norm.ends_with("app/src/services/credential_vault.rs")
        || ctx.norm.contains("r200_fc/credential_vault.rs"))
        && prod.contains("fn revoke_oauth_upstream_best_effort")
        && (!prod.contains("collect_active_oauth_tokens_for_revocation")
            || !prod.contains("send_oauth_revocations_http"))
    {
        emit(
            ctx,
            findings,
            "POOL-SPLIT-PROVISION-R200-FC-001",
            Severity::Critical,
            "credential_vault.rs must drop shared_db leases before RFC 7009 HTTP revocation POSTs",
        );
        return true;
    }
    if (ctx.norm.ends_with("api/src/services/user_vault.rs")
        || ctx.norm.contains("r200_fc/user_vault.rs"))
        && prod.contains("struct UserVaultWriter")
        && (!prod.contains("api_vault_handle_cache") || !prod.contains("evict_api_vault_handle"))
    {
        emit(
            ctx,
            findings,
            "PERF-MEMO-CACHE-R200-FC-003",
            Severity::High,
            "API UserVaultWriter must cache vault handles in bounded LRU and evict on GDPR delete",
        );
        return true;
    }
    false
}

fn check_dp_and_ddl_r200(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/fl/dp/src/ledger.rs")
        || ctx.norm.contains("r200_fc/dp_ledger.rs"))
        && prod.contains("fn join_monotonic")
        && (!prod.contains("is_well_formed") || !prod.contains("Self::poisoned"))
    {
        emit(ctx, findings, "DP-ABSORB-POISON-R200-FC-002", Severity::Critical, "RenyiOdometerState::join_monotonic must poison via Self::poisoned when !is_well_formed()");
        return;
    }
    if (ctx.norm.ends_with("api/src/services/sso.rs") || ctx.norm.contains("r200_fc/sso.rs"))
        && prod.contains("fn consume_sso_link_nonce")
        && (!prod.contains("is_schema_initialized") || !prod.contains("LAST_SSO_NONCE_GC_TS"))
    {
        emit(
            ctx,
            findings,
            "PERF-MEMO-CACHE-R200-FC-003",
            Severity::High,
            "api/src/services/sso.rs must memoize DDL per ConnectionPool and throttle GC",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/services/revery/vault.rs")
        || ctx.norm.contains("r200_fc/revery_vault.rs"))
        && prod.contains("fn persist_scores_to_vault")
        && (!prod.contains("connect_hardened_arc") || !prod.contains("is_vault_schema_ready"))
    {
        emit(
            ctx,
            findings,
            "PERF-MEMO-CACHE-R200-FC-003",
            Severity::High,
            "revery/vault.rs must use connect_hardened_arc and Weak<Database>-memoized schema init",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round200_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r200_fc_rules() {
        assert!(run(
            "relocated/r200_fc/HomeKitManager.swift",
            "func readSensor() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOB-CANCEL-R200-FC-004"));
        assert!(
            run("relocated/r200_fc/dp_ledger.rs", "fn join_monotonic() {}\n")
                .iter()
                .any(|f| f.rule_code == "DP-ABSORB-POISON-R200-FC-002")
        );
        assert!(run(
            "relocated/r200_fc/sso.rs",
            "fn consume_sso_link_nonce() { is_schema_initialized; LAST_SSO_NONCE_GC_TS }\n"
        )
        .is_empty());
    }
}
