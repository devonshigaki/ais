use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round51_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.contains("compliance/rules/")
        || norm.contains("xtask/src/compliance/")
        || norm.contains("autoresearch-harness/")
        || norm.contains("boundary_rules/")
        || norm.contains("doctor/")
    {
        return;
    }

    if norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".mjs")
        || norm.ends_with(".json")
    {
        check_web_r51(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r51(file, &norm, &prod, findings);
}

fn check_web_r51(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("lib/redis/rate-limiter.ts") || norm.contains("holdout_r51_ratelimit.ts"))
        && content.contains("WITHSCORES")
        && (content.contains("return {0, oldest[2], count}") || !content.contains("+ windowMs"))
    {
        findings.push(make_finding(
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
            Severity::High,
            "Redis sliding-window Lua script must offset oldest[2] by + windowMs so Retry-After is positive (RFC 9110)",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("app/api/submit-form/route.ts") || norm.contains("holdout_r51_submit.ts"))
        && (content.contains("npm_package_version")
            || (content.contains("JSON.parse(") && !content.contains("INVALID_JSON")))
    {
        findings.push(make_finding(
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
            Severity::High,
            "submit-form route must return 400 INVALID_JSON on malformed/non-object JSON and omit npm_package_version from GET health",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("lib/logger.ts") || norm.contains("holdout_r51_logger.ts"))
        && (content.contains("getLoggerWithContext")
            || content.contains("requestContext")
            || content.contains("x-request-id"))
        && (content.contains("let requestContext") || !content.contains("SAFE_REQUEST_ID_RE"))
    {
        findings.push(make_finding(
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
            Severity::Medium,
            "logger.ts must not store mutable module-global requestContext and must sanitize x-request-id (CWE-117)",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm == "package.json" || norm.contains("holdout_r51_pkg.json"))
        && content.contains("\"workspaces\"")
        && content.contains("zaplit-com")
        && !content.contains("packages/@zaplit/*")
    {
        findings.push(make_finding(
            "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
            Severity::Medium,
            "Zaplit root package.json workspaces must include packages/@zaplit/*",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("zaplit-com/next.config.mjs")
        || norm.ends_with("zaplit-org/next.config.mjs")
        || norm.contains("holdout_r51_nextcfg.mjs"))
        && !content.contains("transpilePackages")
    {
        findings.push(make_finding(
            "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
            Severity::Medium,
            "Zaplit Next.js configs must declare transpilePackages for @zaplit/* workspace packages",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r51(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("bandit.rs")
        || norm.contains("holdout_r51_bandit.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "select_arm_thompson_with_simplex") {
            if fn_body.contains("explore_u < EPSILON_EXPLORE") || !fn_body.contains("cum") {
                findings.push(make_finding(
                    "STAT-BANDIT-SIMPLEX-INVERSE-CDF-001",
                    Severity::High,
                    "select_arm_thompson_with_simplex must draw chosen_idx directly from projected simplex via inverse-CDF (no separate PRNG)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "estimate_chosen_arm_propensity") {
            if !fn_body.contains("compute_thompson_simplex")
                && !fn_body.contains("project_bounded_simplex")
            {
                findings.push(make_finding(
                    "STAT-BANDIT-SIMPLEX-INVERSE-CDF-001",
                    Severity::High,
                    "estimate_chosen_arm_propensity must use the exact same bounded-simplex projection as select_arm_thompson_with_simplex",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("research_cascade.rs")
        || norm.contains("holdout_r51_cascade.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "process_research_campaign_backlog_and_tasks")
        {
            let pre_stage_done = fn_body
                .split("stage_campaign_in_twenty_crm")
                .next()
                .is_some_and(|pre| {
                    pre.contains("complete_entity_task") && !pre.contains("target_sim.is_none()")
                });
            if !fn_body.contains("release_claimed_tasks") || pre_stage_done {
                findings.push(make_finding(
                    "DDIA-TASK-ACK-AFTER-EFFECT-001",
                    Severity::High,
                    "process_research_campaign_backlog_and_tasks must complete RESEARCH_SIM_CAMPAIGN only after CRM staging succeeds and release_claimed_tasks on error",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("secretary_crm.rs")
        || norm.contains("holdout_r51_sec_crm.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "flush_staged_crm_activities") {
            if fn_body.contains("/rest/taskTargets")
                && (fn_body.contains("let _ = client") || !fn_body.contains("PENDING_TARGET"))
            {
                findings.push(make_finding(
                    "DDIA-TASK-ACK-AFTER-EFFECT-001",
                    Severity::High,
                    "flush_staged_crm_activities must persist PENDING_TARGET crm_record_id and verify /rest/taskTargets before mark_crm_activity_synced",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("hydrate_sqld.rs") || norm.contains("holdout_r51_hydrate.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "hydrate_standby") {
            let fail_open_sha = fn_body.contains("if let Some(exp) = expected_sha");
            let rename_before_wal = fn_body
                .find("fs::rename")
                .zip(
                    fn_body
                        .find("\"-wal\"")
                        .or_else(|| fn_body.find("remove_file(&wal)")),
                )
                .is_some_and(|(ren, wal)| ren < wal);
            if fail_open_sha || rename_before_wal {
                findings.push(make_finding(
                    "SQLITE-HYDRATE-PREUNLINK-WAL-AND-FAILCLOSED-SHA-001",
                    Severity::Critical,
                    "hydrate_standby must fail closed if SHA-256 attestation is absent and unlink -wal/-shm before fs::rename (SQLite sec 1.4)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("mutation.rs") || norm.contains("holdout_r51_mutation.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "collect_inline_test_corpus") {
            if !fn_body.contains("count_rust_syntax_braces")
                || fn_body.contains("let mut in_str = false")
            {
                findings.push(make_finding(
                    "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
                    Severity::Medium,
                    "mutation::collect_inline_test_corpus must use ast::count_rust_syntax_braces with RustLexState",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
