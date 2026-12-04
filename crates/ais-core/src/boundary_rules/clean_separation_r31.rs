use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::ast::strip_cfg_test_blocks;
use crate::boundary_rules::py_lexer::strip_py_comments;
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round31_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
        || rel_str.contains("crates/ais-")
    {
        return;
    }
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.ends_with(".py") {
        let prod = strip_py_comments(content);
        check_bio_cellgemma_decoder_contract(file, &norm_rel, &prod, findings);
        return;
    }
    if !norm_rel.ends_with(".rs") {
        return;
    }
    let non_test = strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&non_test);
    check_sim_hosted_auth_failclosed_and_env(file, &norm_rel, &prod, findings);
    check_sim_zero_commercial_origin(file, &norm_rel, &prod, findings);
    check_jwt_err_oracle(file, &prod, findings);
}

fn check_bio_cellgemma_decoder_contract(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_runner = rel.ends_with("cellgemma_perturbation.py")
        || (prod.contains("class ExpressionDecoder")
            && prod.contains("reconstruct_stage2_residual"));
    if is_runner {
        let bad_task_oh = prod.contains("task_oh") && !prod.contains("[0.0] * 7 + [1.0]");
        let missing_upper = prod.contains("load_decoder_and_controls") && !prod.contains(".upper(");
        let missing_turn_eos = prod.contains("class CellGemmaRunner")
            && !prod.contains("add_eos_token")
            && !prod.contains("<turn|>");
        if bad_task_oh || missing_upper || missing_turn_eos {
            findings.push(make_finding(
                "BIO-CELLGEMMA-DECODER-CONTRACT-001",
                Severity::High,
                "CellGemma runner must encode task_oh = [0.0] * 7 + [1.0], normalize HGNC symbols with .upper(), and register <turn|> EOS",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel.ends_with("run_sim_cg1.py")
        && (prod.contains("max_new_tokens=256") || prod.contains("max_new_tokens = 256"))
    {
        findings.push(make_finding(
            "BIO-CELLGEMMA-DECODER-CONTRACT-001",
            Severity::High,
            "Sim CG-1 runner must not truncate Stage-1 CellGemma generation at max_new_tokens=256 (pre-registered 2048)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sim_hosted_auth_failclosed_and_env(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel.contains("sim-service/") && !rel.contains("testnet-agent-bridge/") {
        return;
    }
    if prod.contains("var(\"PRODUCTION\").is_ok()") {
        findings.push(make_finding(
            "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001",
            Severity::Critical,
            "Simulator crates must evaluate PRODUCTION truthily (never env::var(\"PRODUCTION\").is_ok(), which treats PRODUCTION=false as true)",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "sim_service_auth_middleware") {
        if !fn_body.contains("fail_closed") && !fn_body.contains("is_hosted_runtime") {
            findings.push(make_finding(
                "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001",
                Severity::Critical,
                "sim_service_auth_middleware must fail closed (503) on hosted runtimes when SIM_SERVICE_API_KEY is unset",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "require_bridge_auth") {
        if !fn_body.contains("is_hosted_runtime") {
            findings.push(make_finding(
                "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001",
                Severity::Critical,
                "require_bridge_auth must gate open dev fallback on !is_hosted_runtime() across Cloud Run / K8s / staging / prod",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_sim_zero_commercial_origin(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_sim = rel.contains("sim-core/")
        || rel.contains("sim-service/")
        || rel.contains("sim-runner/")
        || rel.contains("sim-report/")
        || rel.contains("sim-artifacts/")
        || rel.contains("testnet-agent-bridge/");
    if !is_sim || rel.ends_with("bridge.rs") {
        return;
    }
    let fc_io = ["fresh", "credit.io"].concat();
    let fc_com = ["fresh", "credit.com"].concat();
    let fc_env = ["FRESH", "CREDIT_ENV"].concat();
    if prod.contains(&fc_io) || prod.contains(&fc_com) || prod.contains(&fc_env) {
        findings.push(make_finding(
            "CLEAN-SEP-SIM-ZERO-COMMERCIAL-ORIGIN-001",
            Severity::High,
            "Open-source simulator production code must not embed commercial CORS origins or tenant env var names",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_jwt_err_oracle(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "jwt_auth_middleware") {
        if fn_body.contains("Invalid token: {") {
            findings.push(make_finding(
                "SEC-AUTH-JWT-ERR-ORACLE-001",
                Severity::High,
                "jwt_auth_middleware must log internal JWT validation errors server-side and return a constant 401 message",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
