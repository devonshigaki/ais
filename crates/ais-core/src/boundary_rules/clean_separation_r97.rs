use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn check_round97_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_plaid_remove_r97(ctx.file, prod, findings);
    check_gdpr_shred_r97(ctx.file, prod, findings);
    check_sync_honesty_r97(ctx.file, prod, findings);
    check_stateless_estimator_r97(ctx.file, prod, findings);
    check_biostat_utc_r97(ctx.file, prod, findings);
    check_biostat_bessel_r97(ctx.file, prod, findings);
}

fn check_plaid_remove_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "connect_disconnect",
        "connect_disconnect_plaid_item",
        "consumer_connect_toggle",
        "handle_provider_disconnect",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let c = compact_ws(&fn_body);
            if (c.contains("\"plaid\"") || fn_name == "connect_disconnect_plaid_item")
                && !c.contains("revoke_plaid_items_and_purge")
            {
                findings.push(make_finding(
                    "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
                    Severity::Critical,
                    "Plaid disconnect paths must invoke revoke_plaid_items_and_purge",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_gdpr_shred_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "revoke_plaid_items_and_purge") {
        let c = compact_ws(&fn_body);
        if !c.contains("remove_item")
            || (!c.contains("UPDATEvault_credentials")
                && !c.contains("revoke_single_plaid_item_local"))
        {
            findings.push(make_finding(
                "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
                Severity::Critical,
                "revoke_plaid_items_and_purge must call remove_item and revoke vault_credentials",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "execute_gdpr_user_erasure") {
        if !compact_ws(&fn_body).contains("shred_user_vault_key") {
            findings.push(make_finding(
                "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
                Severity::Critical,
                "execute_gdpr_user_erasure must invoke shred_user_vault_key",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_sync_honesty_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "refresh_vault_oauth_source_inner") {
        let c = compact_ws(&fn_body);
        let ingests = c.contains("normalize_and_ingest_domain_payload")
            || c.contains("ingest_oauth_payload_to_vault");
        if !c.contains("fetch_vendor_oauth_payload") || !ingests {
            findings.push(make_finding(
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
                Severity::High,
                "refresh_vault_oauth_source_inner must fetch & ingest payloads before Ok(true)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "ingest_oauth_payload_to_vault") {
        if !compact_ws(&fn_body).contains("normalize_and_ingest_domain_payload") {
            findings.push(make_finding(
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
                Severity::High,
                "ingest_oauth_payload_to_vault must invoke normalize_and_ingest_domain_payload",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_stateless_estimator_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "seed_dual_estimators_in_memory") {
        let c = compact_ws(&fn_body);
        if c.contains("peek(user_id).is_none()") || !c.contains("map.put(") {
            findings.push(make_finding(
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
                Severity::High,
                "seed_dual_estimators_in_memory must overwrite stale cache entries from vault state",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "save_dual_estimators_to_vault_scoped") {
        if !compact_ws(&fn_body).contains("ifpersist_physio") {
            findings.push(make_finding(
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
                Severity::High,
                "save_dual_estimators_to_vault_scoped must gate gtt_physio_estimator_state on persist_physio",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_biostat_utc_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["debias_glucose_postprandial", "debias_hrv_post_workout"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let c = compact_ws(&fn_body);
            if c.contains("..19]") || c.contains("min(19)") || !c.contains("parse_utc_epoch_secs") {
                findings.push(make_finding(
                    "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
                    Severity::High,
                    "Postprandial/post-workout de-biasing must parse RFC 3339 UTC instants without [..19] truncation",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "select_windowed_hrv_pair") {
        let c = compact_ws(&fn_body);
        if !c.contains("MAX_HRV_COUPLING_WINDOW_SECS") || !c.contains("parse_utc_epoch_secs") {
            findings.push(make_finding(
                "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
                Severity::High,
                "select_windowed_hrv_pair must enforce MAX_HRV_COUPLING_WINDOW_SECS",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_biostat_bessel_r97(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "update_baseline_with_window") {
        let c = compact_ws(&fn_body);
        if (!c.contains("value<=0.0") || !c.contains("value.is_finite()"))
            && !c.contains("welford_channel")
        {
            findings.push(make_finding(
                "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
                Severity::High,
                "update_baseline_with_window must guard unobserved <=0.0/non-finite channels",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "welford_channel") {
        let c = compact_ws(&fn_body);
        if !c.contains("value<=0.0") || !c.contains("value.is_finite()") {
            findings.push(make_finding(
                "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
                Severity::High,
                "welford_channel must guard unobserved <=0.0/non-finite channels",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
