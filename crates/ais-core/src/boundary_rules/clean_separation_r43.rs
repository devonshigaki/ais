use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round43_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.contains("compliance/rules/")
        || norm_rel.contains("xtask/src/compliance/")
        || norm_rel.contains("autoresearch-harness/")
        || norm_rel.contains("boundary_rules/")
        || norm_rel.contains("doctor/")
    {
        return;
    }

    check_k8s_and_legacy_crm_r43(file, &norm_rel, content, pallets, findings);

    if !norm_rel.ends_with(".rs") {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r43_");
    if is_agents {
        let prod = strip_rust_line_comments_quote_aware(content);
        check_canary_substrate_research_r43(file, &norm_rel, &prod, findings);
    }
}

fn check_k8s_and_legacy_crm_r43(
    file: &Path,
    norm_rel: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm_rel.contains("infra/k8s/")
        || norm_rel.contains("crates/shigaki-srv/")
        || norm_rel.contains("holdout_r43_");
    if !is_srv {
        return;
    }

    if norm_rel.ends_with("11-agent-service.yaml") || norm_rel.contains("holdout_r43_k8s_canary") {
        if content.contains("SQLD_URL_COM")
            && (!content.contains("PROD_API_URL_COM")
                || !content.contains("api.freshcredit-com.svc.cluster.local"))
        {
            findings.push(make_finding(
                "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
                Severity::Critical,
                "11-agent-service.yaml must configure PROD_API_URL_COM targeting api.freshcredit-com.svc.cluster.local (never sqld or freshcredit-api)",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("BLOCKCHAIN_EXPLORER_URL_COM")
            && (!content.contains("SUBSTRATE_RPC_URL_COM")
                || !content.contains("SUBSTRATE_RPC_URL_ORG")
                || !content.contains("SUBSTRATE_RPC_URL_XYZ"))
        {
            findings.push(make_finding(
                "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
                Severity::Critical,
                "11-agent-service.yaml must configure SUBSTRATE_RPC_URL_{COM,ORG,XYZ} for all 3 validator entities",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if norm_rel.ends_with("06-blockchain.yaml") || norm_rel.contains("holdout_r43_substrate_k8s") {
        let has_external_rpc =
            content.contains("--unsafe-rpc-external") && content.contains("--rpc-methods=safe");
        let crashes_validator = content
            .lines()
            .any(|l| l.contains("--rpc-external") && !l.contains("--unsafe-rpc-external"));
        if crashes_validator
            || ((content.contains("substrate-node-bob") || content.contains("substrate-node-dave"))
                && !has_external_rpc)
        {
            findings.push(make_finding(
                "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
                Severity::Critical,
                "Substrate validator Deployments must use --unsafe-rpc-external --rpc-methods=safe (never bare --rpc-external)",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if (norm_rel.ends_with("infra/k8s/04-satellites.yaml")
        || norm_rel.ends_with("infra/k8s/dynamic-k8s.yml")
        || norm_rel.ends_with("workloads_cfg.rs")
        || norm_rel.ends_with("verify/mail.rs")
        || norm_rel.contains("holdout_r43_legacy_crm"))
        && (content.contains("freshcredit-crm-integrations")
            || content.contains("apollo-enricher")
            || content.contains("apollo-lead-sync")
            || content.contains("crm-webhooks-http"))
    {
        findings.push(make_finding(
            "NO-LEGACY-NODE-CRM-INTEGRATIONS-001",
            Severity::High,
            "Retired legacy Node CRM integration workers/routes must not reappear; use sovereign-agent",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_canary_substrate_research_r43(
    file: &Path,
    norm_rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm_rel.ends_with("sweeps_ext.rs") || norm_rel.contains("holdout_r43_canary") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "sweep_platform_health_with_urls") {
            if fn_body.contains(".unwrap_or(sqld)") || !fn_body.contains("emit_probe_degradation") {
                findings.push(make_finding(
                    "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
                    Severity::Critical,
                    "sweep_platform_health_with_urls must fail closed with emit_probe_degradation instead of substituting sqld for prod_api_url",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm_rel.ends_with("security.rs") || norm_rel.contains("holdout_r43_substrate") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "audit_blockchain_finality") {
            if !fn_body.contains("audit_substrate_rpc_finality") {
                findings.push(make_finding(
                    "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
                    Severity::Critical,
                    "audit_blockchain_finality must delegate :9944/substrate-node endpoints to audit_substrate_rpc_finality",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "audit_substrate_rpc_finality") {
            if !fn_body.contains("chain_getFinalizedHead") || !fn_body.contains("lag <= 16") {
                findings.push(make_finding(
                    "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
                    Severity::Critical,
                    "audit_substrate_rpc_finality must verify chain_getFinalizedHead and enforce lag <= 16",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm_rel.ends_with("agent-service/src/lib.rs") || norm_rel.contains("holdout_r43_apollo_wh")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_apollo_phone_inner") {
            if !fn_body.contains("constant_time_compare_secrets")
                || !fn_body.contains("claim_immutable_nonce")
            {
                findings.push(make_finding(
                    "NO-LEGACY-NODE-CRM-INTEGRATIONS-001",
                    Severity::Critical,
                    "webhook_apollo_phone_inner must verify APOLLO_PHONE_WEBHOOK_TOKEN in constant time and enforce ReplayGuard nonce",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm_rel.ends_with("entity_cell.rs") || norm_rel.contains("holdout_r43_research") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "boot_and_run_entity_cell_loop") {
            if fn_body.contains("\"credit decisioning fintech verification\"")
                || !fn_body.contains("entity_research_profile")
                || !fn_body.contains("build_live_activity_summary")
            {
                findings.push(make_finding(
                    "RESEARCH-NO-TAUTOLOGICAL-EMBED-001",
                    Severity::High,
                    "entity_cell research sweep must use entity_research_profile and build_live_activity_summary rather than static literals",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if norm_rel.ends_with("research.rs") || norm_rel.contains("holdout_r43_research") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_research_sweep") {
            if !fn_body.contains("research:embed_hash")
                || !fn_body.contains("corporate_gov_enabled")
            {
                findings.push(make_finding(
                    "RESEARCH-NO-TAUTOLOGICAL-EMBED-001",
                    Severity::High,
                    "run_entity_research_sweep must cache embedding pair hashes via cursor_watermarks and gate corporate SEC/CFPB probes via corporate_gov_enabled",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round43_catches_tautological_research_embed() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let mut findings = Vec::new();
        check_round43_rules(
            Path::new("crates/agent-roles/src/research.rs"),
            "crates/agent-roles/src/research.rs",
            "async fn run_entity_research_sweep() { let _ = 1; }\n",
            &pallets,
            &mut findings,
        );
        assert!(findings
            .iter()
            .any(|f| f.rule_code == "RESEARCH-NO-TAUTOLOGICAL-EMBED-001"));
    }
}
