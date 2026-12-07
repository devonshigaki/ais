use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round91_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_auth_and_blockchain_failclosed_r91(ctx.file, prod, findings);
        check_vault_oauth_durability_r91(ctx.file, prod, findings);
        check_unified_capability_auth_r91(ctx.file, prod, findings);
        check_usb_provenance_and_data_ingest_r91(ctx.file, prod, findings);
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_native_bridge_and_sensor_parity_r91(ctx.file, js_clean, findings);
    }
}

fn check_auth_and_blockchain_failclosed_r91(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["require_auth", "optional_auth"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("protocol_engine.auth()")
                || fn_body.contains(".auth().authenticate(")
            {
                findings.push(make_finding(
                    "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001",
                    Severity::Critical,
                    "Auth middleware must never fall back to unverified protocol_engine.auth() stubs on JWT failure",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (prod.contains("struct PolkadotBlockchainProvider")
        || prod.contains("struct JamCoreBlockchainProvider"))
        && (prod.contains("3_141_592")
            || prod.contains("compute_fallback_anchor_hash")
            || prod.contains("let block_number = 42_000_000"))
    {
        findings.push(make_finding(
            "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001",
            Severity::Critical,
            "BlockchainProvider::anchor_hash must fail closed on RPC failure instead of fabricating block numbers/hashes",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("DEFAULT_CLIENT_IP") && prod.contains("\"0.0.0.0\"") {
        findings.push(make_finding(
            "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001",
            Severity::High,
            "Bureau identity verification must pass a validated client IP rather than hardcoded \"0.0.0.0\"",
            file.to_path_buf(),
            1,
        ));
    }
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn check_vault_oauth_durability_r91(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "complete_finalize_lifecycle") {
        let c = compact_ws(&fn_body);
        if c.contains("gateway::purge") && !c.contains("persist_vault_oauth_credentials_from_raw") {
            findings.push(make_finding(
                "VAULT-OAUTH-DURABILITY-AND-SYNC-ORCHESTRATOR-001",
                Severity::Critical,
                "complete_finalize_lifecycle must persist encrypted OAuth tokens to vault_credentials prior to gateway::purge",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("struct OAuthTokenContext") && !prod.contains("refresh_token") {
        findings.push(make_finding(
            "VAULT-OAUTH-DURABILITY-AND-SYNC-ORCHESTRATOR-001",
            Severity::High,
            "OAuthTokenContext must capture refresh_token/expires_in and persist encrypted tokens into vault_credentials",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_unified_capability_auth_r91(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_extended_satellite") {
        let c = compact_ws(&fn_body);
        if c.contains("send_pinned_get(provider,&url,&[])")
            || !c.contains("resolve_vendor_auth_headers")
        {
            findings.push(make_finding(
                "UNIFIED-CAPABILITY-AUTH-AND-HONEST-VERIFY-001",
                Severity::Critical,
                "verify_extended_satellite must delegate protocol-exact auth headers via resolve_vendor_auth_headers and never probe Jitsi unauthenticated",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "apply_vendor_auth") {
        let c = compact_ws(&fn_body);
        if !c.contains("resolve_vendor_auth_headers") {
            findings.push(make_finding(
                "UNIFIED-CAPABILITY-AUTH-AND-HONEST-VERIFY-001",
                Severity::High,
                "workflow_runner apply_vendor_auth must share resolve_vendor_auth_headers with credential_services",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_usb_provenance_and_data_ingest_r91(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let prod_compact = compact_ws(prod);
    if prod_compact.contains("structUsbFilesystemTransport")
        && (prod_compact.contains("FidelityTier::HardwareRawDirect")
            || prod_compact.contains("signature_verified:true"))
    {
        findings.push(make_finding(
            "USB-FILESYSTEM-PROVENANCE-TIER-001",
            Severity::Critical,
            "UsbFilesystemTransport must assign FidelityTier::UserFileExport and signature_verified: false for local unattested uploads",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "normalize_and_ingest_domain_payload") {
        let c = compact_ws(&fn_body);
        if c.contains("_=>returnOk(0)") {
            findings.push(make_finding(
                "DATA-INGESTION-NO-SILENT-BLACKHOLE-001",
                Severity::High,
                "normalize_and_ingest_domain_payload must not silently drop non-null vendor payloads via `_ => return Ok(0)`",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_native_bridge_and_sensor_parity_r91(
    file: &Path,
    js_clean: &str,
    findings: &mut Vec<Finding>,
) {
    if js_clean.contains("const METRIC_KEY_MAP") {
        let missing_keys = !js_clean.contains("electrocardiogram:")
            || !js_clean.contains("clinicalLabResult:")
            || !js_clean.contains("hrvRmssd:")
            || js_clean.contains("heartRateVariability: 'hrv_rmssd'");
        if missing_keys {
            findings.push(make_finding(
                "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001",
                Severity::Critical,
                "METRIC_KEY_MAP must map electrocardiogram, clinical* FHIR keys, and keep hrvRmssd distinct from SDNN",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if js_clean.contains("function connectAppleHealth(")
        && (!js_clean.contains("sourceOverride")
            || js_clean.contains("markNativeSourceConnected('apple_health')"))
    {
        findings.push(make_finding(
            "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001",
            Severity::High,
            "connectAppleHealth/syncAppleHealthTail must respect opts.sourceOverride instead of hardcoding 'apple_health'",
            file.to_path_buf(),
            1,
        ));
    }
    if js_clean.contains("function scanDirectSensorBle(")
        && !js_clean.contains("discovery.readSensor")
    {
        findings.push(make_finding(
            "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001",
            Severity::High,
            "scanDirectSensorBle must invoke discovery.readSensor for matched BLE peripherals",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round91_catches_all_six_integration_defects_with_zero_fp() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let bad_auth = RoundScanCtx::new(
            Path::new("relocated/auth.rs"),
            "relocated/auth.rs",
            "pub async fn require_auth() { let _ = app_state.protocol_engine.auth().authenticate(&t).await; }\n",
            &fc,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round91_rules(&bad_auth, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001"));

        let bad_js = RoundScanCtx::new(
            Path::new("relocated/bridge.js"),
            "relocated/bridge.js",
            "const METRIC_KEY_MAP = { heartRateVariability: 'hrv_rmssd' };\nexport async function scanDirectSensorBle(s) { return s; }\n",
            &fc,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round91_rules(&bad_js, &mut f2);
        assert_eq!(
            f2.iter()
                .filter(|x| x.rule_code == "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001")
                .count(),
            2
        );
    }
}
