use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round138_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && (ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml")) {
        check_migration_yaml_r138_fc(ctx, findings);
        return;
    }
    if is_fc && ctx.norm.ends_with(".kt") {
        check_android_kotlin_r138_fc(ctx, findings);
        return;
    }
    if is_fc && ctx.norm.ends_with(".swift") {
        check_ios_swift_r138_fc(ctx, findings);
        return;
    }
    if let Some(js) = ctx.js_prod.as_deref() {
        if is_fc {
            check_js_sqld_and_edge_r138_fc(ctx, js, findings);
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_fc {
        check_rust_workspace_sqld_r138_fc(ctx, prod, findings);
    }
    if is_res {
        check_dp_and_biostat_r138_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
        || norm.ends_with("turso-wasm.bundle.js")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_migration_yaml_r138_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_mig = ctx.norm.ends_with("cloudbuild-migrations.yaml")
        || ctx.norm.contains("r138_fc/cloudbuild_migrations.yaml");
    if !is_mig {
        return;
    }
    let leaks_url = ctx.raw.contains("echo \"Database: $$TURSO_DATABASE_URL\"");
    let raw_pipeline = ctx.raw.contains("/v2/pipeline")
        && (!ctx.raw.contains("x-namespace") || !ctx.raw.contains("8081"));
    if leaks_url || raw_pipeline {
        emit(
            ctx,
            findings,
            "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            Severity::Critical,
            "CloudBuild schema migrations must strip /v1/namespaces/<ns>, attach x-namespace, block :8081, and redact raw TURSO_DATABASE_URL",
        );
    }
}

fn check_js_sqld_and_edge_r138_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let is_edge = ctx.norm.ends_with("infra/cloudflare/worker/src/index.js")
        || ctx.norm.contains("r138_fc/edge_worker.js");
    if is_edge {
        let mut_replay = extract_js_fn_block(js, "isFailoverReplaySafe")
            .is_some_and(|b| b.contains("\"PUT\"") || b.contains("\"DELETE\""));
        let fails_500 =
            js.contains("response.status < 500") || !js.contains("GATEWAY_FAILOVER_STATUSES");
        let misses_ws = !js.contains("websocket");
        if mut_replay || fails_500 || misses_ws {
            emit(
                ctx,
                findings,
                "EDGE-FAILOVER-GATEWAY-ONLY-AND-RFC9110-SAFE-REPLAY-001",
                Severity::Critical,
                "Cloudflare edge failover must restrict replay to safe RFC 9110 methods, fail over only on gateway statuses, and pass through websockets",
            );
            return;
        }
    }

    let replaces_libsql =
        js.contains(".replace('libsql://'") || js.contains(".replace(\"libsql://\"");
    let builds_raw_pipe = js.contains("+ '/v2/pipeline'")
        || js.contains("+ \"/v2/pipeline\"")
        || js.contains("+ '/v3/pipeline'")
        || js.contains("+ \"/v3/pipeline\"");
    if replaces_libsql && builds_raw_pipe && !js.contains("x-namespace") {
        emit(
            ctx,
            findings,
            "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            Severity::Critical,
            "Browser/JS Hrana clients must strip /v1/namespaces/<ns> and forward x-namespace",
        );
    }
}

fn extract_js_fn_block<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
    let needle = format!("function {fn_name}(");
    let idx = src.find(&needle)?;
    let rest = &src[idx..];
    let brace = rest.find('{')?;
    let mut depth = 0i32;
    for (off, ch) in rest[brace..].char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[..=brace + off]);
            }
        }
    }
    None
}

fn check_rust_workspace_sqld_r138_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let allow_remote_builder = ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx.norm.ends_with("data_plane/vault_guard.rs")
        || ctx.norm.contains("crates/db/libsql/")
        || ctx.norm.contains("crates/adapters/sqld-adapter/");
    if !allow_remote_builder
        && (prod.contains("Builder::new_remote(") || prod.contains("Builder::new_remote_replica("))
    {
        emit(
            ctx,
            findings,
            "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            Severity::Critical,
            "Production Rust code outside shared-wiring must not invoke raw libsql::Builder::new_remote* directly",
        );
        return;
    }

    let allow_cloud_client =
        ctx.norm.ends_with("services/user_database.rs") || ctx.norm.contains("crates/db/libsql/");
    if !allow_cloud_client
        && (prod.contains("CloudClient::new(") || prod.contains("get_user_cloud_client_wrapper("))
    {
        emit(
            ctx,
            findings,
            "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            Severity::Critical,
            "Production routes/services must use UserDatabaseService::vault_* or shared_wiring::open_remote_libsql_with_namespace instead of CloudClient::new",
        );
    }
}

fn check_android_kotlin_r138_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let rule = "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001";
    if (ctx.norm.ends_with("BiometricAuthManager.kt")
        || ctx.norm.contains("r138_fc/BiometricAuthManager.kt"))
        && (raw
            .split("override fun onAuthenticationFailed()")
            .skip(1)
            .any(|s| {
                s.split('}')
                    .next()
                    .is_some_and(|b| b.contains("continuation.resume"))
            })
            || !raw.contains("Dispatchers.Main"))
    {
        emit(ctx, findings, rule, Severity::Critical, "BiometricAuthManager.kt must dispatch BiometricPrompt on Dispatchers.Main and never resume continuation inside non-terminal onAuthenticationFailed()");
        return;
    }
    if (ctx.norm.ends_with("EncryptionKeyManager.kt")
        || ctx.norm.contains("r138_fc/EncryptionKeyManager.kt"))
        && (raw.contains("setUserAuthenticationParameters(\n                0,")
            || raw.contains("setUserAuthenticationParameters(0,")
            || !raw.contains("StrongBoxUnavailableException"))
    {
        emit(ctx, findings, rule, Severity::Critical, "EncryptionKeyManager.kt must use bounded biometric validity and StrongBoxUnavailableException fallback");
        return;
    }
    if (ctx.norm.ends_with("CryptoService.kt") || ctx.norm.contains("r138_fc/CryptoService.kt"))
        && (!raw.contains("salt.isEmpty()")
            || !raw.contains("IV_LENGTH + GCM_TAG_LENGTH")
            || !raw.contains("updateAAD"))
    {
        emit(ctx, findings, rule, Severity::Critical, "CryptoService.kt must implement RFC 5869 empty-salt fallback, >= 28-byte AES-GCM validation, and updateAAD");
        return;
    }
    if (ctx.norm.ends_with("FreshCreditWebView.kt")
        || ctx.norm.contains("r138_fc/FreshCreditWebView.kt"))
        && (!raw.contains("this@FreshCreditWebView.url") || !raw.contains("'vault'"))
    {
        emit(ctx, findings, rule, Severity::High, "FreshCreditWebView.kt must enforce top-level WebView URL checks in onPermissionRequest and expose 'vault' capability");
    }
}

fn check_ios_swift_r138_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let rule = "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001";
    if (ctx
        .norm
        .ends_with("Capabilities/Auth/EncryptionKeyManager.swift")
        || ctx.norm.contains("r138_fc/ios_EncryptionKeyManager.swift"))
        && (!raw.contains("kSecAttrSynchronizable") || !raw.contains("errSecDuplicateItem"))
    {
        emit(ctx, findings, rule, Severity::High, "iOS EncryptionKeyManager.swift must enforce kSecAttrSynchronizable: false and errSecDuplicateItem recovery");
        return;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Journal/JournalStore.swift")
        || ctx.norm.contains("r138_fc/ios_JournalStore.swift"))
        && !raw.contains("authenticating:")
    {
        emit(ctx, findings, rule, Severity::High, "iOS JournalStore.swift must bind entry ID and entryType as AES-GCM AAD via authenticating:");
    }
}

fn check_dp_and_biostat_r138_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let dp_rule = "DP-VECTOR-L2-CLIP-AND-SCALED-ERFCX-ANALYTIC-GAUSSIAN-001";
    if (ctx.norm.ends_with("fl/dp/src/mechanisms.rs")
        || ctx.norm.contains("r138_fc/fl_dp_mechanisms.rs"))
        && extract_all_rust_fn_spans(prod, None, "add_gaussian_noise")
            .into_iter()
            .any(|b| !b.contains("l2_clip("))
    {
        emit(ctx, findings, dp_rule, Severity::Critical, "fl_dp::add_gaussian_noise must enforce internal l2_clip() projection before discrete lattice quantization");
        return;
    }
    if (ctx.norm.ends_with("sim-core/src/privacy.rs")
        || ctx.norm.contains("r138_fc/sim_privacy.rs"))
        && (extract_all_rust_fn_spans(prod, None, "analytic_gaussian_sigma")
            .into_iter()
            .any(|b| b.contains("epsilon.exp()") || !b.contains("erfcx_nonneg_f64"))
            || extract_all_rust_fn_spans(prod, None, "advanced_composition_epsilon")
                .into_iter()
                .any(|b| b.contains("avg_epsilon")))
    {
        emit(ctx, findings, dp_rule, Severity::Critical, "sim_core::privacy must use scaled erfcx Analytic Gaussian calibration and heterogeneous advanced composition");
        return;
    }
    check_biostat_r138_fc(ctx, prod, findings);
}

fn check_biostat_r138_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let bio_rule = "BIOSTAT-FDR-F64-DUVAL-TWEEDIE-AND-SCALE-FREE-SENSITIVITY-001";
    if (ctx.norm.ends_with("research/hypothesis.rs")
        || ctx.norm.contains("r138_fc/research_hypothesis.rs"))
        && extract_all_rust_fn_spans(prod, None, "generate_from_correlations_with_n")
            .into_iter()
            .any(|b| !b.contains("correlation_p_value_f64"))
    {
        emit(
            ctx,
            findings,
            bio_rule,
            Severity::High,
            "research/hypothesis.rs must use f64 correlation_p_value_f64 before BH/BY FDR ranking",
        );
        return;
    }
    if (ctx.norm.ends_with("research/bayesian.rs")
        || ctx.norm.contains("r138_fc/research_bayesian.rs"))
        && (extract_all_rust_fn_spans(prod, None, "resolve_param_mle")
            .into_iter()
            .any(|b| b.contains(".max(1e-5)"))
            || !prod.contains("standard_normal_cdf_f64"))
    {
        emit(ctx, findings, bio_rule, Severity::High, "research/bayesian.rs must avoid 1e-5 sigma floors and normalize positive-truncated Gaussian priors");
        return;
    }
    if (ctx.norm.ends_with("validation/meta/funnel.rs")
        || ctx.norm.contains("r138_fc/meta_funnel.rs"))
        && (prod.contains("let _ = contours;")
            || prod.contains("i as f64 * 0.01")
            || !prod.contains("super::bias::trim_and_fill"))
    {
        emit(ctx, findings, bio_rule, Severity::High, "validation/meta/funnel.rs must adapt SE grid, implement Peters contours, and delegate trim_and_fill to super::bias");
        return;
    }
    if (ctx.norm.ends_with("validation/sensitivity/local.rs")
        || ctx.norm.contains("r138_fc/sensitivity_local.rs"))
        && (prod.contains("actual_step > 1e-12") || prod.contains("range.max(1.0)"))
    {
        emit(ctx, findings, bio_rule, Severity::High, "validation/sensitivity/local.rs must use scale-relative step tolerances without 1e-12/1.0 truncation");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round138_fc_smoke_covers_all_rules() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::FreshCredit,
            PalletKind::Research,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "r138_fc/any_service.rs",
                "async fn x() { let _ = CloudClient::new(u, t).await; }\n",
            ),
            (
                "r138_fc/edge_worker.js",
                "function isFailoverReplaySafe(r) { return r.method === \"PUT\"; }\n",
            ),
            (
                "r138_fc/BiometricAuthManager.kt",
                "override fun onAuthenticationFailed() { continuation.resume(mapOf()) }\n",
            ),
            (
                "r138_fc/fl_dp_mechanisms.rs",
                "pub fn add_gaussian_noise(values: &mut [f32], s: f64, c: f64) { let _ = (values, s, c); }\n",
            ),
            (
                "r138_fc/meta_funnel.rs",
                "fn generate_contour(contours: &[f64]) { let _ = contours; }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_round138_fc_rules(&ctx, &mut out);
        }
        assert_eq!(
            out.len(),
            5,
            "Expected 5 distinct R138-FC findings, got {out:?}"
        );
    }
}
