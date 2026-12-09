use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round111_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);

    if is_fc
        && ctx
            .norm
            .ends_with("apps/service/crm/src/logic-functions/package-lock.json")
    {
        findings.push(make_finding(
            "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
            Severity::Medium,
            "Remove stale npm package-lock.json when active pnpm-lock.yaml is present in the same directory",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_fc_crypto_and_gdpr_r111(ctx, prod, findings);
        check_fc_merchant_diversity_r111(ctx, prod, findings);
    }
    if is_agents {
        check_agents_osv_and_sbom_r111(ctx, prod, findings);
    }
}

fn check_fc_crypto_and_gdpr_r111(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("SigningKey::from_bytes(")
            && (body.contains(".unwrap_or([0u8; 32])")
                || body.contains(".unwrap_or_default()")
                || ((body.contains("compute_raw(")
                    || body.contains("hex::decode(")
                    || body.contains("derive_"))
                    && !body.contains("Zeroizing")))
        {
            findings.push(make_finding(
                "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
                Severity::Critical,
                format!("{fn_name} must fail closed (never [0u8; 32] fallback) and wrap raw Ed25519 key seeds in Zeroizing"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if body.contains("insert_blind_index_alias(") {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("let_=crate::services::embed::insert_blind_index_alias(")
                || compact.contains("let_=insert_blind_index_alias(")
            {
                findings.push(make_finding(
                    "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
                    Severity::High,
                    format!("{fn_name} must propagate insert_blind_index_alias errors instead of discarding Result"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("SHARED_USER_ERASE_SQL") {
        let required = [
            "shadow_profiles",
            "identity_blind_index",
            "native_handoff_nonces",
            "provider_snapshots",
            "device_attestation_keys",
            "financial_trust_ledger",
            "zk_credential_proofs",
            "ingestion_lineage",
            "ondevice_av_feature_logs",
        ];
        if required.iter().any(|t| !prod.contains(t))
            || !prod.contains("claimed_entra_oid")
            || !prod.contains("collect_erasure_auxiliary_db_names")
        {
            findings.push(make_finding(
                "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001",
                Severity::Critical,
                "SHARED_USER_ERASE_SQL and purge_shared_user_tables_ssot must cover shadow_profiles/claimed_entra_oid, blind-index, device-attestation, lineage, trust-ledger, and collect_erasure_auxiliary_db_names",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_name in ["collect_user_share_db_names", "collect_erasure_share_dbs"] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if !fn_body.contains("collect_erasure_auxiliary_db_names") {
                findings.push(make_finding(
                    "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001",
                    Severity::High,
                    format!("{fn_name} must delegate to shared_wiring::gdpr_erasure::collect_erasure_auxiliary_db_names so both report_shares and claimed shadow_profiles vaults are purged"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_fc_merchant_diversity_r111(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("let merchant_diversity =")
            && (!body.contains("shannon_entropy_mm(")
                || (body.contains("shannon_entropy(&counts)")
                    && !body.contains("total_outflows > k_merchants")))
        {
            findings.push(make_finding(
                "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
                Severity::High,
                format!("{fn_name} must compute merchant_diversity over bounded trailing-90d outflows with [0, log2(K)]-clamped shannon_entropy_mm"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_agents_osv_and_sbom_r111(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "scan_osv_batch_with_store")
    {
        if fn_body.contains("CAPTURE_OSV_IDS") && !fn_body.contains("CAPTURE_OSV_ALL_HIT_IDS") {
            findings.push(make_finding(
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
                Severity::High,
                "scan_osv_batch_with_store must compare security:osv_known_ids against the un-truncated CAPTURE_OSV_ALL_HIT_IDS querybatch set so remediating CVEs never causes .take(48) window-shift false P1 alerts",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "fetch_osv_chunk_hits") {
        if fn_body.contains("next_page_token")
            && !fn_body.contains("for _page")
            && !fn_body.contains("while ")
        {
            findings.push(make_finding(
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
                Severity::Medium,
                "fetch_osv_chunk_hits must drain OSV next_page_token in a bounded loop rather than a single follow-up page",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "entity_sbom_repos") {
        if fn_body.contains("FreshcreditXyz")
            && (!fn_body.contains("\"research\"") || !fn_body.contains("\"simulator\""))
        {
            findings.push(make_finding(
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
                Severity::High,
                "entity_sbom_repos(FreshcreditXyz) must monitor research and simulator alongside ais and agents",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "load_dependency_sbom_filtered")
    {
        if fn_body.contains("arr.into_iter().take(3000)") {
            findings.push(make_finding(
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
                Severity::High,
                "load_dependency_sbom_filtered must filter allowed_repos before capping so u-z packages are not silently dropped",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
