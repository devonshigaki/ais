use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round113_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if (ctx.norm.ends_with("/package-lock.json") || ctx.norm.ends_with("/yarn.lock"))
        && !ctx.norm.contains("/node_modules/")
        && ctx.file.with_file_name("pnpm-lock.yaml").is_file()
    {
        findings.push(make_finding(
            "CLEAN-SEP-SINGLE-JS-LOCKFILE-ALL-DIRS-001",
            Severity::Medium,
            "Coexisting package-lock.json/yarn.lock alongside active pnpm-lock.yaml causes SBOM & CI drift",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_fc || is_agents || is_srv {
        check_zero_key_fallbacks_r113(ctx, prod, findings);
    }
    if is_fc {
        check_fc_gdpr_shadow_and_embed_jwt_r113(ctx, prod, findings);
        check_fc_orthogonal_merchant_entropy_r113(ctx, prod, findings);
    }
    if is_agents {
        check_agents_osv_delta_first_r113(ctx, prod, findings);
    }
}

fn check_zero_key_fallbacks_r113(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !prod.contains("[0u8; 32]") {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if !body.contains("[0u8; 32]") || body.contains("prev_hash") {
            continue;
        }
        let is_crypto_sink = body.contains("compute_raw(")
            || body.contains("compute_hex(")
            || body.contains("mac_multi(")
            || body.contains("derive_api_csrf_hmac_key")
            || body.contains("derive_csrf_hmac_key")
            || body.contains("SigningKey::from_bytes(");
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if is_crypto_sink
            && (compact.contains(".unwrap_or([0u8;32])")
                || compact.contains(".unwrap_or_else(||[0u8;32])")
                || compact.contains(".unwrap_or_else(||hex::encode([0u8;32]))"))
        {
            findings.push(make_finding(
                "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
                Severity::Critical,
                format!("{fn_name} must fail closed instead of falling back to an all-zero [0u8; 32] cryptographic key/digest"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_fc_gdpr_shadow_and_embed_jwt_r113(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("collect_erasure_auxiliary_db_names(")
        && prod.contains("pub async fn collect_erasure_auxiliary_db_names")
        && (!prod.contains("trim_end_matches(\".db\")")
            || !prod.contains("user_database_name")
            || !prod.contains("resolve_erasure_subject_ids"))
    {
        findings.push(make_finding(
            "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
            Severity::Critical,
            "gdpr_erasure.rs must strip .db OPFS suffixes, expand Turso user_database_name, and export resolve_erasure_subject_ids",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    for fn_name in ["execute_full_account_deletion", "execute_api_gdpr_erasure"] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if !fn_body.contains("resolve_erasure_subject_ids") {
                findings.push(make_finding(
                    "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
                    Severity::Critical,
                    format!("{fn_name} must resolve claimed shadow_user_ids via resolve_erasure_subject_ids so staging, DP ledgers, and vault DEKs are purged/shredded across all aliases"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "is_web_vault_shredded")
    {
        if fn_body.contains("return false") || fn_body.contains("Ok(true)") {
            findings.push(make_finding(
                "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
                Severity::Critical,
                "is_web_vault_shredded must fail closed (return true on DB/query errors, using !matches!(..., Ok(false)))",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_name in [
        "exchange_embed_plaid_token",
        "create_plaid_link_token_handler",
        "claim_search_staging_handler",
        "create_native_handoff_token_handler",
        "create_wallet_nonce_handler",
        "verify_wallet_signature_handler",
    ] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("extract_and_verify_embed_token(&headers)")
                && !fn_body.contains("is_user_vault_shredded")
            {
                findings.push(make_finding(
                    "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
                    Severity::Critical,
                    format!("{fn_name} must enforce extract_and_verify_active_embed_token / vault shred checks before serving post-erasure embed SDK requests"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_fc_orthogonal_merchant_entropy_r113(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("merchant_diversity") {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("let merchant_diversity =") && body.contains("outflow_category_key(") {
            findings.push(make_finding(
                "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
                Severity::High,
                format!("{fn_name} must group merchant_diversity by canonical_merchant_key(tx) rather than outflow_category_key(tx) so it is non-collinear with spending_entropy"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_agents_osv_delta_first_r113(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "classify_osv_advisory")
    {
        if fn_body.contains("UNCLASSIFIED") && !fn_body.contains("ecosystem_specific") {
            findings.push(make_finding(
                "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001",
                Severity::Medium,
                "classify_osv_advisory must inspect affected[].database_specific/ecosystem_specific.severity before falling back to UNCLASSIFIED",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "scan_osv_batch_with_store")
    {
        if fn_body.contains("CAPTURE_OSV_ALL_HIT_IDS") && !fn_body.contains("KNOWN_OSV_IDS_HINT") {
            findings.push(make_finding(
                "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001",
                Severity::High,
                "scan_osv_batch_with_store must load prev_ids into KNOWN_OSV_IDS_HINT before hydration so newly introduced advisories are prioritized ahead of known baselines",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
