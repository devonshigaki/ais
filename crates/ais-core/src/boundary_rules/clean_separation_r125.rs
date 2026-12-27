use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round125_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
    {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);

    if is_fc && ctx.norm.ends_with(".js") {
        check_browser_storage_r125(ctx, findings);
        return;
    }
    if is_fc && ctx.norm.ends_with("sync-foundations.sh") {
        check_sync_foundations_r125(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_blockchain_bola_r125(ctx, prod, findings);
        check_shred_failclosed_r125(ctx, prod, findings);
    }
    if is_res {
        check_biostat_r125(ctx, prod, findings);
    }
}

fn check_blockchain_bola_r125(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn api_key_auth_middleware") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "api_key_auth_middleware")
        {
            if fn_body.contains("validate_api_key") && !fn_body.contains("Claims::new_service") {
                findings.push(make_finding(
                    "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
                    Severity::Critical,
                    "api_key_auth_middleware must inject Claims::new_service into request extensions so downstream BOLA handlers work uniformly",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn anchor_hash") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "anchor_hash") {
            if fn_body.contains("create_hash")
                && fn_body.contains("AnchorRequest")
                && (!fn_body.contains("Extension(claims)")
                    || !fn_body.contains("claims.sub")
                    || !fn_body.contains("claims.token_type")
                    || !fn_body.contains("nomt_root"))
            {
                findings.push(make_finding(
                    "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
                    Severity::Critical,
                    "anchor_hash must enforce Extension<Claims> subject BOLA guard and forbid user nomt_root anchors",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_shred_failclosed_r125(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn resolve_live_tenant_roots_and_shred_check") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "resolve_live_tenant_roots_and_shred_check",
        ) {
            if (fn_body.contains("is_user_vault_shredded")
                || fn_body.contains("batch_check_shredded_vaults"))
                && (fn_body.contains("Err(_) => {}")
                    || fn_body.contains("Err(_) => ()")
                    || fn_body.contains(".unwrap_or_default()")
                    || (!fn_body.contains("batch_check_shredded_vaults")
                        && fn_body.matches("return Err(").count() < 2)
                    || (fn_body.contains("batch_check_shredded_vaults")
                        && !fn_body.contains(".map_err(")))
            {
                findings.push(make_finding(
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                    Severity::Critical,
                    "resolve_live_tenant_roots_and_shred_check must fail closed on Err rather than silently returning live roots",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn reject_if_vault_shredded") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "reject_if_vault_shredded")
        {
            if fn_body.contains("Result<(), Response>")
                && (!fn_body.contains("service_unavailable_response")
                    || !fn_body.contains("shredded_unauthorized_response"))
            {
                findings.push(make_finding(
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                    Severity::Critical,
                    "API reject_if_vault_shredded must distinguish 401 VAULT_SHREDDED from 503 VAULT_UNAVAILABLE outage",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn verify_sso_vault_not_shredded") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "verify_sso_vault_not_shredded")
        {
            if !fn_body.contains("SERVICE_UNAVAILABLE") {
                findings.push(make_finding(
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                    Severity::Critical,
                    "verify_sso_vault_not_shredded must return 503 SERVICE_UNAVAILABLE on transient DB error",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn get_browser_database_token") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "get_browser_database_token")
        {
            if fn_body.contains("is_user_vault_shredded")
                && (!fn_body.contains("SERVICE_UNAVAILABLE")
                    || !fn_body.contains("StatusCode::GONE"))
            {
                findings.push(make_finding(
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                    Severity::Critical,
                    "get_browser_database_token must return 410 VAULT_SHREDDED on shred and 503 VAULT_UNAVAILABLE on DB outage",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_browser_storage_r125(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.raw.contains("fc_payments_vault_cursor")
        || ctx.raw.contains("fc_login_sessions_vault_cursor"))
        && (!ctx.raw.contains("getDatabaseInfo") || !ctx.raw.contains("userId"))
    {
        findings.push(make_finding(
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
            Severity::High,
            "Vault feed cursors in localStorage must be scoped by db.getDatabaseInfo().userId",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.raw.contains("onboarding-step-")
        && (ctx.raw.contains("localStorage.setItem")
            || ctx.raw.contains("querySelector('[name=\"' +"))
    {
        findings.push(make_finding(
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
            Severity::High,
            "Onboarding drafts must use sessionStorage and safe form.elements.namedItem without localStorage.setItem or selector injection",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.raw.contains("agent_offline_message_queue")
        && (ctx.raw.contains("localStorage.setItem")
            || (ctx.raw.contains("cache.put(")
                && (!ctx.raw.contains("no-store") || !ctx.raw.contains("private"))))
    {
        findings.push(make_finding(
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
            Severity::High,
            "Offline agent message queue must use sessionStorage and guard Cache.put against no-store/private responses",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_biostat_r125(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn calculate_r_hat") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "calculate_r_hat") {
            if fn_body.contains("f64::INFINITY") || !fn_body.contains("values.len() - mid") {
                findings.push(make_finding(
                    "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
                    Severity::High,
                    "calculate_r_hat must use symmetric split halves (values.len() - mid) and a finite upper bound instead of f64::INFINITY",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn compute_metric_statistics") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "compute_metric_statistics")
        {
            if !fn_body.contains("indexed_values.len() < 4") || !fn_body.contains("total_cmp") {
                findings.push(make_finding(
                    "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
                    Severity::High,
                    "compute_metric_statistics must preserve original ReplicationResult indices, require len >= 4 for IQR outliers, and sort with f64::total_cmp",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("impl EffectSize for OddsRatio") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, Some("OddsRatio"), "calculate")
        {
            if !fn_body.contains("a == 0.0 || b == 0.0 || c == 0.0 || d == 0.0") {
                findings.push(make_finding(
                    "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
                    Severity::High,
                    "OddsRatio::calculate must compute exact MLE on non-zero tables and apply Haldane-Anscombe +0.5 only when a zero cell is present",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("impl SobolAnalyzer") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, Some("SobolAnalyzer"), "analyze")
        {
            if fn_body.contains(".unwrap_or(&0.0)") {
                findings.push(make_finding(
                    "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
                    Severity::High,
                    "SobolAnalyzer::analyze must propagate missing outputs as f64::NAN rather than substituting 0.0",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("impl MorrisAnalyzer") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            Some("MorrisAnalyzer"),
            "run_trajectory",
        ) {
            if fn_body.contains(".unwrap_or(&0.0)") {
                findings.push(make_finding(
                    "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
                    Severity::High,
                    "MorrisAnalyzer::run_trajectory must skip missing outputs rather than substituting 0.0",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_sync_foundations_r125(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let extracted_sim = ctx.raw.contains("cleanly extracted standalone repository");
    let missing_strict_pairs = !extracted_sim
        && ctx.raw.contains("STRICT_FOUNDATION_PARITY")
        && (!ctx.raw.contains("crates/sim-service") || !ctx.raw.contains("apps/simulator"));
    if ctx.raw.contains("SKIP (active local edits in simulator)") || missing_strict_pairs {
        findings.push(make_finding(
            "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
            Severity::High,
            "sync-foundations.sh must not skip simulator drift checks and must enforce parity across all 7 simulator crate/app pairs",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
