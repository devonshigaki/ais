use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round127_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    if !is_fc {
        return;
    }

    if ctx.norm.ends_with("AndroidManifest.xml") {
        check_android_healthconnect_manifest_parity(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_plaid_env_and_consent_r127(ctx, prod, findings);
    check_kalshi_ed25519_and_fp_r127(ctx, prod, findings);
    check_oauth_refresh_and_telemetry_r127(ctx, prod, findings);
}

fn check_android_healthconnect_manifest_parity(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .raw
        .contains("android.permission.health.READ_HEART_RATE")
    {
        let required = [
            "READ_HEART_RATE_VARIABILITY",
            "READ_RESTING_HEART_RATE",
            "READ_HEART_RATE",
            "READ_SLEEP",
            "READ_STEPS",
            "READ_ACTIVE_CALORIES_BURNED",
            "READ_BLOOD_GLUCOSE",
            "READ_NUTRITION",
            "READ_HYDRATION",
            "READ_BLOOD_PRESSURE",
            "READ_WEIGHT",
            "READ_LEAN_BODY_MASS",
            "READ_VO2_MAX",
            "READ_BODY_FAT",
            "READ_OXYGEN_SATURATION",
            "READ_RESPIRATORY_RATE",
            "READ_BODY_TEMPERATURE",
            "READ_SKIN_TEMPERATURE",
            "READ_EXERCISE",
        ];
        if required.iter().any(|perm| !ctx.raw.contains(perm)) {
            findings.push(make_finding(
                "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001",
                Severity::High,
                "AndroidManifest.xml must declare all 19 Health Connect permissions in parity with HealthConnectManager",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_plaid_env_and_consent_r127(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let retired_host = ["https://development.", "plaid.com"].concat();
    if prod.contains(&retired_host) {
        findings.push(make_finding(
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
            Severity::Critical,
            "Plaid client must route 'development' / 'limited_production' to production.plaid.com rather than retired development.plaid.com",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn fetch_item_investment_payloads") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "fetch_item_investment_payloads",
        ) {
            let calls_gated_endpoint = fn_body.contains("get_investments_holdings_with_token")
                || fn_body.contains("get_investments_transactions_with_token")
                || fn_body.contains("get_liabilities_with_token");
            if calls_gated_endpoint
                && (!fn_body.contains("get_item_with_token")
                    || !fn_body.contains("consented_products"))
            {
                findings.push(make_finding(
                    "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
                    Severity::Critical,
                    "fetch_item_investment_payloads must gate /investments and /liabilities calls on consented products from get_item_with_token",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_kalshi_ed25519_and_fp_r127(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn parse_private_key") && prod.contains("KALSHI-ACCESS-KEY") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "parse_private_key")
        {
            if !fn_body.contains("SigningKey::from_pkcs8_pem") {
                findings.push(make_finding(
                    "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
                    Severity::High,
                    "Kalshi parse_private_key must accept Ed25519 PKCS#8 keys alongside RSA-PSS keys",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (prod.contains("KALSHI-ACCESS-KEY") || prod.contains("KalshiPosition"))
        && prod.contains("fn fetch_positions")
    {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "fetch_positions") {
            let has_fp = fn_body.contains("position_fp") || prod.contains("position_fp");
            if fn_body.contains("market_positions") && !has_fp {
                findings.push(make_finding(
                    "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
                    Severity::High,
                    "Kalshi fetch_positions must parse OpenAPI 3.40+ fixed-point position_fp / *_dollars fields",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_oauth_refresh_and_telemetry_r127(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn refresh_vault_oauth_source_inner") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "refresh_vault_oauth_source_inner",
        ) {
            if fn_body.contains("query_active_oauth_cred")
                && (!fn_body.contains("secret_payload_ct")
                    || !fn_body.contains("fetch_non_wearable_oauth_payload"))
            {
                findings.push(make_finding(
                    "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
                    Severity::High,
                    "refresh_vault_oauth_source_inner must dispatch both wearable and non-wearable OAuth adapters with secret_payload_ciphertext metadata",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn fallback_generic_batch") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "fallback_generic_batch")
        {
            if fn_body.contains("whoop")
                && (!fn_body.contains("build_provenance_envelope")
                    || !fn_body.contains("wearable_telemetry"))
            {
                findings.push(make_finding(
                    "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
                    Severity::High,
                    "fallback_generic_batch must emit canonical build_provenance_envelope domain vectors for wearable and direct-sensor telemetry",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
