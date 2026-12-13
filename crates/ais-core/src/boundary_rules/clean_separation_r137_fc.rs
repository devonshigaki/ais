use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round137_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && ctx.norm.ends_with(".swift") {
        check_native_keychain_and_nav_r137(ctx, findings);
        return;
    }

    if let Some(js) = ctx.js_prod.as_deref() {
        if is_fc {
            check_browser_hrana_r137(ctx, js, findings);
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_sqld_replica_and_cloudclient_r137(ctx, prod, findings);
        check_consumer_vault_lock_r137(ctx, prod, findings);
    }

    if is_res {
        check_dp_lattice_and_biostat_r137(ctx, prod, findings);
    }
}

fn emit_sqld_r137(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, msg: &str) {
    findings.push(make_finding(
        "SQLD-REPLICA-CLOUDCLIENT-AND-BROWSER-HRANA-NS-001",
        Severity::Critical,
        msg,
        ctx.file.to_path_buf(),
        1,
    ));
}

fn check_browser_hrana_r137(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let is_browser_db = ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r137_fc/browser_hrana.js");
    if !is_browser_db {
        return;
    }
    if js.contains("TURSO_DATABASE_URL.replace('libsql://'")
        && (js.contains("httpUrl + '/v2/pipeline'") || !js.contains("'x-namespace'"))
    {
        emit_sqld_r137(
            ctx,
            findings,
            "Browser direct Hrana fallback must use resolveDirectHranaTarget and forward x-namespace",
        );
    }
}

fn check_native_keychain_and_nav_r137(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let is_macos = raw.contains("WKScriptMessageHandler")
        && (ctx.norm.contains("macos/") || ctx.norm.contains("r137_fc/macos_ContentView.swift"));
    if is_macos {
        let missing_dp_keychain = raw.contains("loadOrCreateVaultBackupKey")
            && (!raw.contains("kSecUseDataProtectionKeychain")
                || !raw.contains("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"));
        let failopen_nil_nav = raw.contains("decidePolicyFor")
            && raw
                .split("decidePolicyFor")
                .nth(1)
                .and_then(|s| s.split("isAllowedOrigin").next())
                .is_some_and(|head| head.contains("decisionHandler(.allow)"));
        let unguarded_media = raw.contains("requestMediaCapturePermissionFor")
            && raw
                .split("requestMediaCapturePermissionFor")
                .nth(1)
                .and_then(|s| s.split("decisionHandler(.grant)").next())
                .is_some_and(|head| !head.contains("frame.isMainFrame"));
        let unbounded_read = raw.contains("loadVaultBackup(")
            && raw.contains("Data(contentsOf: fileUrl)")
            && !raw.contains("fileSizeKey");
        if missing_dp_keychain || failopen_nil_nav || unguarded_media || unbounded_read {
            findings.push(make_finding(
                "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001",
                Severity::Critical,
                "macOS ContentView must use Data Protection Keychain, pre-read backup size bounds, fail-closed nil-URL navigation, and isMainFrame media checks",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    let is_ios_env = (ctx.norm.ends_with("EnvironmentSensorManager.swift")
        || ctx
            .norm
            .contains("r137_fc/ios_EnvironmentSensorManager.swift"))
        && raw.contains("loadVaultBackup");
    if is_ios_env
        && ((raw.contains("Data(contentsOf: fileUrl)") && !raw.contains("fileSizeKey"))
            || (raw.contains("loadOrCreateVaultBackupKey")
                && !raw.contains("kSecAttrSynchronizable")))
    {
        findings.push(make_finding(
            "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001",
            Severity::Critical,
            "iOS EnvironmentSensorManager must enforce kSecAttrSynchronizable: false and pre-read fileSizeKey bounds on vault backups",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn emit_r137_fc(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sqld_replica_r137(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("shared-wiring/src/lib.rs")
        || ctx.norm.contains("r137_fc/shared_wiring_lib.rs"))
        && extract_all_rust_fn_spans(prod, None, "open_remote_replica_with_namespace")
            .into_iter()
            .any(|b| b.contains("new_remote_replica") && !b.contains("SyncProtocol::V1"))
    {
        emit_sqld_r137(
            ctx,
            findings,
            "open_remote_replica_with_namespace must force SyncProtocol::V1 when namespaced",
        );
        return true;
    }
    if (ctx.norm.ends_with("platform_database/operations.rs")
        || ctx.norm.ends_with("platform_database/impls.rs")
        || ctx.norm.ends_with("wiring_legacy/database.rs")
        || ctx.norm.contains("r137_fc/platform_db.rs"))
        && (prod.contains("Builder::new_remote_replica(")
            || prod.contains("Initializing with Turso Cloud sync: {}"))
    {
        emit_sqld_r137(ctx, findings, "Platform/legacy remote replicas must use open_remote_replica_with_namespace without logging raw URLs");
        return true;
    }
    false
}

fn check_sqld_replica_and_cloudclient_r137(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if check_sqld_replica_r137(ctx, prod, findings) {
        return;
    }
    if (ctx.norm.ends_with("services/sync/mod.rs")
        || ctx.norm.ends_with("services/sync/operations.rs")
        || ctx.norm.ends_with("services/turso_platform.rs")
        || ctx.norm.contains("r137_fc/sync_ops.rs"))
        && prod.contains("CloudClient::new(")
    {
        emit_sqld_r137(ctx, findings, "Sync and TursoPlatformClient must use open_remote_libsql_with_namespace instead of un-namespaced CloudClient::new");
        return;
    }
    if (ctx.norm.ends_with("services/user_database.rs")
        || ctx.norm.contains("r137_fc/user_database.rs"))
        && extract_all_rust_fn_spans(prod, None, "get_user_cloud_client_wrapper")
            .into_iter()
            .any(|b| b.contains("CloudClient::new(") && !b.contains("split_sqld_namespace_url"))
    {
        emit_sqld_r137(ctx, findings, "get_user_cloud_client_wrapper must reject /v1/namespaces/<ns> URLs via split_sqld_namespace_url");
        return;
    }
    check_turso_sync_wire_r137(ctx, prod, findings);
}

fn check_turso_sync_wire_r137(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r137_fc/turso_sync.rs"))
        && extract_all_rust_fn_spans(prod, None, "execute_turso_hrana_request")
            .into_iter()
            .any(|b| b.contains("Network error: {}") && !b.contains("without_url()"))
    {
        emit_sqld_r137(
            ctx,
            findings,
            "execute_turso_hrana_request must redact reqwest URLs via e.without_url()",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/turso_sync/url_resolver.rs")
        || ctx.norm.contains("r137_fc/url_resolver.rs"))
        && (!prod.contains("8081") || !prod.contains("[\"v3\", \"pipeline\"]"))
    {
        emit_sqld_r137(ctx, findings, "turso_sync/url_resolver.rs must reject admin port :8081 and trailing segments past /v1/namespaces/<ns>");
    }
}

fn check_consumer_vault_lock_r137(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/consumer/pages/vault.rs")
        || ctx.norm.contains("r137_fc/consumer_vault.rs"))
        && (!prod.contains("consumer_catalog()")
            || !prod.contains("build_catalog_connected_source"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-FOUNDATION-LOCK-TAG-AND-CROSS-PALLET-DOCTOR-001",
            Severity::High,
            "consumer/pages/vault.rs must preserve dynamic consumer_catalog() iteration while delegating source card helpers to vault_sources",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_dp_lattice_and_biostat_r137(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("fl/dp/src/mechanisms.rs")
        || ctx.norm.contains("r137_fc/fl_dp_mechanisms.rs"))
        && extract_all_rust_fn_spans(prod, None, "add_gaussian_scalar_noise")
            .into_iter()
            .any(|b| {
                b.contains("1.0 + 1.0 / lattice")
                    || !b.contains("add_gaussian_scalar_noise_with_sensitivity")
            })
    {
        emit_r137_fc(
            ctx,
            findings,
            "DP-DISCRETE-LATTICE-SENSITIVITY-AND-BUDGET-LOCK-001",
            Severity::Critical,
            "add_gaussian_scalar_noise must delegate to add_gaussian_scalar_noise_with_sensitivity with CKS lattice sensitivity",
        );
        return;
    }
    check_biostat_ols_causal_r137(ctx, prod, findings);
}

fn check_biostat_ols_causal_r137(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let bio = "BIOSTAT-CAUSAL-BACKDOOR-AND-WETLAB-OLS-SCALE-EQUIVARIANCE-001";
    if (ctx.norm.ends_with("wetlab_calibration/ols.rs")
        || ctx.norm.contains("r137_fc/wetlab_ols.rs"))
        && extract_all_rust_fn_spans(prod, None, "fit_ols_qr")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "fit_ols_ridge"))
            .any(|b| b.contains("1e-12") || b.contains("avg_diag"))
    {
        emit_r137_fc(
            ctx,
            findings,
            bio,
            Severity::High,
            "wetlab_calibration/ols.rs must equilibrate column norms in QR and Ridge without 1e-12 cutoffs or intercept penalty",
        );
        return;
    }
    if (ctx.norm.ends_with("research/causal.rs") || ctx.norm.contains("r137_fc/research_causal.rs"))
        && extract_all_rust_fn_spans(prod, None, "estimate_causal_effect_adjusted")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "estimate_causal_effect",
            ))
            .any(|b| b.contains("1e-12") || b.contains(".max(1e-4)"))
    {
        emit_r137_fc(
            ctx,
            findings,
            bio,
            Severity::High,
            "research/causal.rs must center/SD-equilibrate backdoor OLS and omit 1e-12 variance cutoffs or 1e-4 CI floors",
        );
        return;
    }
    if (ctx.norm.ends_with("validation/power/sample_size.rs")
        || ctx.norm.contains("r137_fc/power_sample_size.rs"))
        && (prod.contains("-0.9999")
            || prod.contains("d_abs < 1e-4")
            || prod.contains("ratio.max(1e-4)"))
    {
        emit_r137_fc(
            ctx,
            findings,
            bio,
            Severity::High,
            "validation/power/sample_size.rs must not clamp correlations to 0.9999 or truncate small effect sizes/ratios at 1e-4",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round137_fc_smoke_covers_all_rules() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::FreshCredit,
            PalletKind::Research,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "r137_fc/platform_db.rs",
                "async fn init() { let _ = Builder::new_remote_replica(p, u, t).build().await; }\n",
            ),
            (
                "r137_fc/macos_ContentView.swift",
                "class Coordinator: WKScriptMessageHandler { func decidePolicyFor(navigationAction: WKNavigationAction) { decisionHandler(.allow) } }\n",
            ),
            (
                "r137_fc/fl_dp_mechanisms.rs",
                "pub fn add_gaussian_scalar_noise(v: f64, sigma: f64) -> f64 { let eff = sigma * (1.0 + 1.0 / lattice); eff }\n",
            ),
            (
                "r137_fc/wetlab_ols.rs",
                "fn fit_ols_qr(y: &[f64], x_mat: &[Vec<f64>]) -> Option<Vec<f64>> { if diag.abs() < 1e-12 { return None; } None }\n",
            ),
            (
                "r137_fc/consumer_vault.rs",
                "fn build_connected_sources() { vec![\"plaid\"] }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_round137_fc_rules(&ctx, &mut out);
        }
        assert_eq!(
            out.len(),
            5,
            "Expected 5 distinct R137-FC findings, got {out:?}"
        );
    }
}
