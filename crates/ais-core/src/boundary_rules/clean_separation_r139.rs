use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::boundary_rules::py_lexer::strip_py_comments;
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round139_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if !ctx.pallets.contains(&PalletKind::Research) {
        return;
    }

    if ctx.norm.ends_with(".mobileconfig")
        || ctx.norm.ends_with(".provisionprofile")
        || ctx.norm.ends_with(".entitlements")
    {
        findings.push(make_finding(
            "BND-MDM-SSOT-001",
            Severity::High,
            "Mobile provisioning/MDM profiles must not be duplicated in the research tree (canonical MDM lives in native/ios/mdm)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with(".py")
        || ctx.norm.ends_with(".sh")
        || ctx.norm.ends_with(".toml")
        || ctx.norm.ends_with(".yml")
        || ctx.norm.ends_with(".yaml")
        || ctx.norm.ends_with("Dockerfile")
    {
        check_bio_license_and_proxy_r139(ctx, findings);
    }

    if ctx.norm.ends_with(".py") {
        let prod_py = strip_py_comments(ctx.raw);
        check_hpke_ssot_and_wetlab_r139(ctx, &prod_py, findings);
        check_eval_bundle_totality_r139(ctx, &prod_py, findings);
        check_bio_modal_contracts_r139(ctx, &prod_py, findings);
        return;
    }

    if let Some(prod_rs) = ctx.rust_prod.as_deref() {
        check_firewall_bioemu2_parity_r139(ctx, prod_rs, findings);
    }
}

fn check_hpke_ssot_and_wetlab_r139(
    ctx: &RoundScanCtx<'_>,
    prod_py: &str,
    findings: &mut Vec<Finding>,
) {
    let is_canonical_vault = ctx.norm.ends_with("seal_blinded_vault.py")
        || ctx.norm.ends_with("docas_genomics/vault_export.py")
        || ctx.norm.contains("/tests/");
    if !is_canonical_vault
        && (prod_py.contains("def _hpke_open_x25519_aad(")
            || prod_py.contains("def load_pilot_study_bundle(")
            || prod_py.contains("b\"eae_prk\""))
    {
        findings.push(make_finding(
            "CRYPTO-HPKE-SSOT-001",
            Severity::Critical,
            "Duplicate HPKE opener/KDF/bundle loader detected outside canonical vault SSOT (import from seal_blinded_vault / vault_export)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if !ctx.norm.starts_with("code/tools/wetlab_hardware/")
        && !ctx.norm.contains("/tests/")
        && (prod_py.contains("chat.db") || prod_py.contains("knowledgeC.db"))
    {
        findings.push(make_finding(
            "BND-WETLAB-LOCATION-001",
            Severity::High,
            "Live macOS TCC SQLite store ingestion (chat.db / knowledgeC.db) is strictly confined to code/tools/wetlab_hardware/",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_eval_bundle_totality_r139(
    ctx: &RoundScanCtx<'_>,
    prod_py: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.ends_with("evaluate_pilot1_concordance.py") {
        return;
    }
    let has_tasks = [
        "\"circumplex\" in tt",
        "\"pvt\" in tt",
        "\"spatial\" in tt",
        "\"gonogo\" in tt",
        "\"nback\" in tt",
    ]
    .iter()
    .all(|t| prod_py.contains(t));
    let has_streams = [
        "acoustic_debrief_stream",
        "video_debrief_stream",
        "cuffless_bp_stream",
        "environmental_context_stream",
        "biomarker_panel_manifest",
        "genomic_wgs_manifest",
    ]
    .iter()
    .all(|s| prod_py.contains(s));
    let has_nback_not_null = prod_py.contains("nback_d_prime IS NOT NULL");
    let skips_live_on_bundle = prod_py.contains(
        "qc.get(\"artifact_tag\") == \"live_stage1\" and str(qc.get(\"date\")) not in bundle_dates",
    );
    let has_cascade = prod_py.contains("evaluate_three_paper_cascade(");

    if !has_tasks || !has_streams || !has_nback_not_null || skips_live_on_bundle || !has_cascade {
        findings.push(make_finding(
            "EVAL-BUNDLE-TOTALITY-001",
            Severity::Critical,
            "evaluate_pilot1_concordance.py must ingest all switchboard tasks & debrief/biomarker streams, guard nback_d_prime IS NOT NULL, merge live_stage1+bundle_stage1, and run evaluate_three_paper_cascade",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_bio_license_and_proxy_r139(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let text = if ctx.norm.ends_with(".py") {
        strip_py_comments(ctx.raw)
    } else {
        ctx.raw.to_string()
    };
    let lower = text.to_ascii_lowercase();
    if lower.contains("packagefeedproxy.microsoft.io")
        || lower.contains("croningp/assembly_go")
        || lower.contains("import longreadclock")
        || lower.contains("from longreadclock")
    {
        findings.push(make_finding(
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
            Severity::Critical,
            "Blocked internal corporate PyPI proxy (packagefeedproxy.microsoft.io), AGPL-3.0 (assembly_go), or unlicensed iwsadi/LongReadClock dependency",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }
    if !ctx.norm.ends_with("policy.py")
        && (lower.contains("medgemma")
            || lower.contains("txgemma")
            || lower.contains("google/hear"))
        && !text.contains("ORG_501C3_NON_COMMERCIAL")
    {
        findings.push(make_finding(
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
            Severity::Critical,
            "Google HAI-DEF models (MedGemma/TxGemma/HeAR) require explicit ORG_501C3_NON_COMMERCIAL custody gating",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_bio_modal_contracts_r139(
    ctx: &RoundScanCtx<'_>,
    prod_py: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("slow_epigenetic_deconvolution.py")
        && (!prod_py.contains("INDETERMINATE_NO_5MC_TAGS")
            || !prod_py.contains("MM")
            || !prod_py.contains("ML"))
    {
        findings.push(make_finding(
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
            Severity::Critical,
            "slow_epigenetic_deconvolution.py must enforce MM/ML 5mC long-read tag verification and emit INDETERMINATE_NO_5MC_TAGS on short-read WGS",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm.ends_with("dynamics_bioemu2.py")
        && (!prod_py.contains("BIOEMU_2_MIT")
            || !prod_py.contains("evaluate_policy(")
            || !prod_py.contains("IN_SILICO_HYPOTHESIS"))
    {
        findings.push(make_finding(
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
            Severity::Critical,
            "dynamics_bioemu2.py must enforce BIOEMU_2_MIT policy gating and IN_SILICO_HYPOTHESIS epistemic tagging",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_firewall_bioemu2_parity_r139(
    ctx: &RoundScanCtx<'_>,
    prod_rs: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx
        .norm
        .ends_with("docas-genomics-promoter/src/firewall.rs")
    {
        return;
    }
    let has_enum = prod_rs.contains("enum ModelArtifact");
    let mentions_bioemu = prod_rs.contains("bioemu") || prod_rs.contains("BioEmu");
    if has_enum && mentions_bioemu && !prod_rs.contains("bioemu_2_mit") {
        findings.push(make_finding(
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
            Severity::High,
            "Rust firewall ModelArtifact must serialize BioEmu2Mit as bioemu_2_mit matching Python policy.py",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let _ = extract_all_rust_fn_spans(prod_rs, None, "evaluate_policy");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round139_smoke() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "code/tools/dup.py",
                "def _hpke_open_x25519_aad(a, b, c, d, e): return b''\n",
            ),
            (
                "docas-genomics-promoter/src/firewall.rs",
                "enum ModelArtifact { BioEmu2Mit }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_round139_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 2);
    }
}
