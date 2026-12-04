use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::boundary_rules::py_lexer::strip_py_comments;
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round30_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if rel_str.ends_with(".rs") {
        let prod = strip_rust_line_comments_quote_aware(content);
        check_master_law_total_parity(file, rel_str, &prod, findings);
        check_sim_genome_bijection_and_docas(file, rel_str, &prod, findings);
        check_firewall_cellgemma_parity(file, rel_str, &prod, pallets, findings);
        check_srv_vram_kepler_fit(file, rel_str, &prod, pallets, findings);
        return;
    }
    if rel_str.ends_with(".py") {
        let prod = strip_py_comments(content);
        check_bio_perturb_and_fdr(file, rel_str, &prod, findings);
        check_bio_pde_boundary_honesty(file, rel_str, content, &prod, findings);
        check_py_cellgemma_commercial_bleed(file, rel_str, &prod, pallets, findings);
        return;
    }
    if (rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") || rel_str.ends_with(".js"))
        && (pallets.contains(&PalletKind::FreshCredit)
            || rel_str.contains("tisming")
            || rel_str.contains("zaplit"))
    {
        check_web_cellgemma_commercial_bleed(file, rel_str, content, findings);
    }
    if (rel_str.ends_with(".service") || rel_str.ends_with(".yaml") || rel_str.ends_with(".yml"))
        && pallets.contains(&PalletKind::SovereignSrv)
    {
        check_srv_vram_kepler_fit(file, rel_str, content, pallets, findings);
    }
}

fn check_master_law_total_parity(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with("master_law.rs") {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "step_fixed_i64") {
        if !fn_body.contains("saturating_mul") && !fn_body.contains("checked_mul") {
            findings.push(make_finding(
                "PROTO-MASTER-LAW-TOTAL-PARITY-002",
                Severity::Critical,
                "MasterLaw step_fixed_i64 must use checked/saturating i128 arithmetic across all repositories",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "step") {
        if fn_body.contains("lambda_plus") && !fn_body.contains("is_finite()") {
            findings.push(make_finding(
                "PROTO-MASTER-LAW-TOTAL-PARITY-002",
                Severity::High,
                "MasterLaw float step must guard inputs/outputs with .is_finite() against Inf*0=NaN",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_sim_genome_bijection_and_docas(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("sim-core/src/genome.rs") {
        let mut seen_traits: std::collections::HashSet<usize> = std::collections::HashSet::new();
        for fn_name in [
            "isolation_resilience",
            "default_susceptibility",
            "cooperation_tendency",
            "risk_tolerance",
            "emotion_sensitivity",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if let Some(pos) = fn_body.find("get_trait(") {
                    let rest = &fn_body[pos + 10..];
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(t_idx) = digits.parse::<usize>() {
                        if !seen_traits.insert(t_idx) || t_idx == 12 || t_idx == 13 || t_idx == 14 {
                            findings.push(make_finding(
                                "SIM-GENOME-LOCUS-BIJECTION-001",
                                Severity::High,
                                format!("Genome trait accessor '{fn_name}' aliases reserved/colliding trait index {t_idx}"),
                                file.to_path_buf(),
                                1,
                            ));
                        }
                    }
                } else if fn_name == "emotion_sensitivity" && fn_body.contains("alleles[30]") {
                    findings.push(make_finding(
                        "SIM-GENOME-LOCUS-BIJECTION-001",
                        Severity::High,
                        "Genome::emotion_sensitivity must not alias risk_tolerance alleles[30..31]",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }
    if rel_str.ends_with("sim-core/src/agent.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "update_trust_master_law") {
            if fn_body.contains("expectation_s = (current_tau")
                && !fn_body.contains("self.expectation")
            {
                findings.push(make_finding(
                    "SIM-DOCAS-GERSHGORIN-AND-EXPECTATION-001",
                    Severity::High,
                    "Agent::update_trust_master_law must compute mismatch against self.expectation rather than current_tau",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("sim-core/src/docas.rs")
        && prod.contains("struct DocasCouplingMatrix")
        && !prod.contains("is_strictly_diagonally_dominant")
    {
        findings.push(make_finding(
            "SIM-DOCAS-GERSHGORIN-AND-EXPECTATION-001",
            Severity::High,
            "DocasCouplingMatrix must validate strict Gershgorin row diagonal dominance",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_firewall_cellgemma_parity(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("docas-genomics-promoter/src/firewall.rs")
        && prod.contains("enum ModelArtifact")
        && !prod.contains("CellGemmaE4bApache2")
    {
        findings.push(make_finding(
            "CUSTODY-FIREWALL-ENUM-PARITY-001",
            Severity::High,
            "Rust firewall ModelArtifact enum must mirror Python CELLGEMMA_E4B_APACHE2 custody parity",
            file.to_path_buf(),
            1,
        ));
    }
    if pallets.contains(&PalletKind::FreshCredit)
        && (rel_str.starts_with("apps/") || rel_str.starts_with("crates/"))
    {
        for marker in ["cellgemma", "ExpressionDecoder", "cellgemma_perturbation"] {
            if prod.contains(marker) {
                findings.push(make_finding(
                    "FC-GINA-CELLGEMMA-AND-PERTURB-003",
                    Severity::Critical,
                    format!("Statutory GINA/ECOA firewall breach: commercial FreshCredit references '{marker}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_srv_vram_kepler_fit(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if (rel_str.contains("infra/systemd/") || rel_str.contains("infra/k8s/"))
        && (content.contains("cellgemma-e4b") || content.contains("gemma-4-E4B"))
    {
        findings.push(make_finding(
            "SRV-VRAM-BUDGET-AND-KEPLER-FIT-001",
            Severity::Critical,
            "Kepler GTX 670 host (2,000 MiB VRAM, no BF16) cannot schedule multi-GB BF16 CellGemma/Gemma-4 models",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_bio_perturb_and_fdr(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("cellgemma_perturbation.py")
        || (prod.contains("google/cellgemma-e4b") && rel_str.ends_with(".py"))
    {
        let missing_rev = !prod.contains("CELLGEMMA_REVISION_SHA") && !prod.contains("revision=");
        let missing_basal = !prod.contains("INDETERMINATE_ZERO_BASAL");
        let missing_res = !prod.contains("mean_delta_global") && !prod.contains("baseline");
        let missing_epistemic = !prod.contains("IN_SILICO_HYPOTHESIS");
        if missing_rev || missing_basal || missing_res || missing_epistemic {
            findings.push(make_finding(
                "BIO-PERTURB-RESIDUAL-AND-ASSAY-GUARD-001",
                Severity::High,
                "CellGemma perturbation runner must pin commit revision=, gate INDETERMINATE_ZERO_BASAL, subtract mean_delta_global, and tag IN_SILICO_HYPOTHESIS",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("genome_docas_mapper.py")
        && prod.contains("find_significant_associations")
        && !prod.contains("q_value")
        && !prod.contains("benjamini")
    {
        findings.push(make_finding(
            "STAT-MULTI-GENE-FDR-001",
            Severity::High,
            "genome_docas_mapper::find_significant_associations must apply Benjamini-Yekutieli FDR correction rather than unadjusted pval < alpha",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_bio_pde_boundary_honesty(
    file: &Path,
    rel_str: &str,
    content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with(".py")
        && content.contains("Neumann (reflective) boundaries")
        && prod.contains("np.roll(")
        && !prod.contains("mode=\"edge\"")
    {
        findings.push(make_finding(
            "BIO-PDE-BOUNDARY-HONESTY-001",
            Severity::High,
            "PDE Laplacian comment claims Neumann reflective boundaries while code executes periodic np.roll without mode=\"edge\" support",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_py_cellgemma_commercial_bleed(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if pallets.contains(&PalletKind::FreshCredit)
        && (rel_str.starts_with("apps/") || rel_str.starts_with("crates/"))
    {
        for marker in ["cellgemma", "ExpressionDecoder", "cellgemma_perturbation"] {
            if prod.contains(marker) {
                findings.push(make_finding(
                    "FC-GINA-CELLGEMMA-AND-PERTURB-003",
                    Severity::Critical,
                    format!("Commercial FreshCredit Python file references CellGemma perturbation symbol '{marker}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_web_cellgemma_commercial_bleed(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("genomics-opfs-vault.mjs") {
        return;
    }
    for marker in ["cellgemma", "ExpressionDecoder", "cellgemma_perturbation"] {
        if content.contains(marker) {
            findings.push(make_finding(
                "FC-GINA-CELLGEMMA-AND-PERTURB-003",
                Severity::Critical,
                format!("Commercial/marketing web code references CellGemma symbol '{marker}'"),
                file.to_path_buf(),
                1,
            ));
        }
    }
}
