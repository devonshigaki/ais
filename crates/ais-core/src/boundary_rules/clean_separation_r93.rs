use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn check_round93_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_oauth_protocol_and_lease_r92(ctx.file, prod, findings);
    check_vault_credential_shred_aad_r92(ctx.file, prod, findings);
    check_dataplane_scrub_and_opchain_r92(ctx.file, prod, findings);
    check_missingness_utc_and_fhir_bundle_r92(ctx.file, prod, findings);
}

fn check_oauth_protocol_and_lease_r92(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "oauth_client_auth_for") {
        let c = compact_ws(&fn_body);
        if !c.contains("HttpBasic")
            || !c.contains("\"quickbooks\"")
            || !c.contains("\"ramp\"")
            || !c.contains("\"x\"")
        {
            findings.push(make_finding(
                "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
                Severity::Critical,
                "oauth_client_auth_for must enforce RFC 6749 HttpBasic for quickbooks, ramp, deel, spotify, reddit, paypal, and x",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "oauth_refresh_spec") {
        let c = compact_ws(&fn_body);
        if !c.contains("\"whoop\"") || !c.contains("\"offline\"") || c.contains("auth.letsdeel.com")
        {
            findings.push(make_finding(
                "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
                Severity::Critical,
                "oauth_refresh_spec must pass scope=\"offline\" on WHOOP v2 and use https://app.deel.com/oauth2/tokens for Deel",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "legacy_oauth_env_and_url") {
        if compact_ws(&fn_body).contains("auth.letsdeel.com") {
            findings.push(make_finding(
                "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
                Severity::Critical,
                "legacy_oauth_env_and_url must use https://app.deel.com/oauth2/tokens for Deel",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "refresh_vault_oauth_source") {
        let c = compact_ws(&fn_body);
        if !c.contains("run_with_lease") {
            findings.push(make_finding(
                "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
                Severity::Critical,
                "refresh_vault_oauth_source must serialize single-use refresh rotation via freshcredit_consistency::run_with_lease",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_vault_credential_shred_aad_r92(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "persist_wearable_vault_credentials",
        "store_encrypted_plaid_credential",
        "persist_rotated_vault_oauth_tokens",
        "encrypt_rotated_token_pair",
        "persist_vault_oauth_credentials_from_raw",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let c = compact_ws(&fn_body);
            let calls_raw = c.contains("freshcredit_security::encrypt_token(");
            let delegates_pair = fn_name == "persist_rotated_vault_oauth_tokens"
                && c.contains("encrypt_rotated_token_pair");
            if (!c.contains("encrypt_vault_credential_token") && !delegates_pair) || calls_raw {
                findings.push(make_finding(
                    "VAULT-CREDENTIAL-SHRED-AAD-001",
                    Severity::Critical,
                    "vault_credentials token writes must use shreddable row-bound encrypt_vault_credential_token (never raw global encrypt_token)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if compact_ws(prod).contains("INSERTINTOvault_credentials")
        && compact_ws(prod).contains("freshcredit_security::encrypt_token(")
    {
        findings.push(make_finding(
            "VAULT-CREDENTIAL-SHRED-AAD-001",
            Severity::Critical,
            "Files writing to vault_credentials must never encrypt tokens with unshreddable global freshcredit_security::encrypt_token",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "resolve_vault_credential_subkey") {
        let c = compact_ws(&fn_body);
        if !c.contains("is_user_vault_shredded") || !c.contains("resolve_user_dek_bytes") {
            findings.push(make_finding(
                "VAULT-CREDENTIAL-SHRED-AAD-001",
                Severity::Critical,
                "resolve_vault_credential_subkey must enforce is_user_vault_shredded and resolve_user_dek_bytes",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_dataplane_scrub_and_opchain_r92(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "complete_finalize_lifecycle") {
        let c = compact_ws(&fn_body);
        if c.contains("normalize_and_ingest_domain_payload") && !c.contains("get_user_cloud_client")
        {
            findings.push(make_finding(
                "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
                Severity::High,
                "complete_finalize_lifecycle must route domain ingestion to get_user_cloud_client when provisioned",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "normalize_and_ingest_domain_payload") {
        let c = compact_ws(&fn_body);
        if !c.contains("normalize_and_ingest_inner") {
            findings.push(make_finding(
                "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
                Severity::High,
                "normalize_and_ingest_domain_payload must scrub raw payload blobs when targeting shared_db",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "append_integrity_op_for_user") {
        let c = compact_ws(&fn_body);
        if !c.contains("WHEREuser_id=?1") {
            findings.push(make_finding(
                "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
                Severity::High,
                "append_integrity_op_for_user must scope prev_op_hash lookup to user_id",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_missingness_utc_and_fhir_bundle_r92(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("pub struct CommerceFeatureVector")
        && !prod.contains("spending_stability_observed")
    {
        findings.push(make_finding(
            "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
            Severity::High,
            "CommerceFeatureVector must carry explicit spending_stability_observed missingness flag",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "normalize_ts_key") {
        let c = compact_ws(&fn_body);
        if !c.contains("parse_from_rfc3339") || c.contains("[..19]") {
            findings.push(make_finding(
                "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
                Severity::High,
                "normalize_ts_key must convert RFC 3339 offsets to UTC via parse_from_rfc3339 rather than slicing [..19]",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("struct ClinicalFhirNormalizer")
        && (!prod.contains("extract_all") || !prod.contains("\"Bundle\""))
    {
        findings.push(make_finding(
            "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
            Severity::High,
            "ClinicalFhirNormalizer must expand HL7 FHIR R4 Bundle entry[].resource arrays via extract_all",
            file.to_path_buf(),
            1,
        ));
    }
}
