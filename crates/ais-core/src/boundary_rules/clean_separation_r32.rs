use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round32_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs")
        || rel_str.contains("compliance/rules/")
        || rel_str.contains("autoresearch-harness/")
    {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r32_");
    if !is_agents {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_ai_ssrf_userinfo(file, &prod, findings);
    check_mcp_2025_spec_auth(file, &prod, findings);
    check_entity_cell_splitbrain(file, &prod, findings);
    check_mail_tls_and_rfc8601_auth(file, rel_str, &prod, findings);
    check_bandit_phipson_smyth_and_mc(file, &prod, findings);
    check_kepler_full_source_lock(file, &prod, findings);
}

fn check_ai_ssrf_userinfo(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_local_inference_url") {
        let parses_url = fn_body.contains("url::Url::parse") || fn_body.contains("Url::parse");
        let checks_userinfo = fn_body.contains("username()") || fn_body.contains("password()");
        if !parses_url || !checks_userinfo || fn_body.contains("strip_prefix(\"http://\")") {
            findings.push(make_finding(
                "AI-SSRF-USERINFO-001",
                Severity::Critical,
                "is_local_inference_url must use url::Url::parse and reject userinfo@host credentials",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_mcp_2025_spec_auth(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "mcp_rpc_handler") {
        let uses_dedicated_tok = fn_body.contains("mcp_api_token()");
        let uses_reports_tok = fn_body.contains("verify_reports_bearer");
        let wildcard_sec = fn_body.contains("GovernorRole::Secretary");
        let has_proto_ver =
            fn_body.contains("2025-06-18") && fn_body.contains("MCP-Protocol-Version");
        let checks_origin = fn_body.contains("ORIGIN") || fn_body.contains("is_allowed_mcp_origin");
        if uses_reports_tok
            || wildcard_sec
            || !uses_dedicated_tok
            || !has_proto_ver
            || !checks_origin
        {
            findings.push(make_finding(
                "MCP-2025-SPEC-AUTH-001",
                Severity::Critical,
                "mcp_rpc_handler must enforce dedicated mcp_api_token(), least-privilege role, Origin validation, and MCP 2025-06-18 lifecycle",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_entity_cell_splitbrain(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_server") {
        if fn_body.contains("boot_all_entity_cells")
            && (fn_body.contains("agent_service.db")
                || fn_body.contains("spawn_background_workers("))
        {
            findings.push(make_finding(
                "ENTITY-CELL-SPLITBRAIN-001",
                Severity::Critical,
                "run_server() must run solely on EntityCell enclaves without opening legacy agent_service.db or duplicate spawn_background_workers",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_mail_tls_and_rfc8601_auth(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("secretary_imap.rs")
        || rel_str.ends_with("secretary_tunnel.rs")
        || rel_str.ends_with("mail_audit.rs")
        || rel_str.contains("holdout_r32_")
        || rel_str.contains("relocated/"))
        && prod.contains("ServerName::try_from")
        && prod.contains("canonical_mail_domain()")
        && !prod.contains("resolve_mail_tls_server_name")
    {
        findings.push(make_finding(
            "MAIL-TLS-IP-SNI-001",
            Severity::High,
            "Mail TLS clients must resolve SNI via resolve_mail_tls_server_name instead of synthesizing mail.<entity-domain>",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_trusted_auth_results") {
        if fn_body.contains("serv_id != \"localhost\"")
            || fn_body.contains("serv_id == \"localhost\"")
            || !prod.contains("strip_rfc5322_comments")
        {
            findings.push(make_finding(
                "MAIL-TLS-IP-SNI-001",
                Severity::Critical,
                "verify_trusted_auth_results must strip RFC 5322 comments and never trust 'localhost' or substring header.from matching",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_bandit_phipson_smyth_and_mc(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "compute_by_fdr_summary") {
        if fn_body.contains("fisher_exact_upper_tail_p")
            || !fn_body.contains("phipson_smyth_platform_pvals")
        {
            findings.push(make_finding(
                "BANDIT-PHIPSON-SMYTH-001",
                Severity::High,
                "compute_by_fdr_summary must use exact Phipson-Smyth within-platform permutation p-values instead of rounded Fisher-on-SNIPS",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "select_arm_thompson_with_propensity") {
        if fn_body.contains("MC_TRIALS: usize = 64") {
            findings.push(make_finding(
                "BANDIT-PHIPSON-SMYTH-001",
                Severity::Medium,
                "Thompson propensity estimation must use MC_TRIALS >= 1024 with unified Laplace smoothing",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_kepler_full_source_lock(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_kepler_evaluator_lock") {
        if fn_body.contains("KEPLER_EVALUATOR_SPEC.as_bytes()")
            && !prod.contains("include_str!(\"gpu_autoresearch.rs\")")
        {
            findings.push(make_finding(
                "AUTO-KEPLER-FULLSRC-001",
                Severity::High,
                "verify_kepler_evaluator_lock must digest canonicalized full evaluator source via include_str!(\"gpu_autoresearch.rs\")",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
