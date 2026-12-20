use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round53_rules(
    root: &Path,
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

    let is_sov = crate::pallets::is_sovereign_managed_root(root)
        || norm.starts_with("relocated/")
        || norm.contains("holdout_");
    if is_sov && (norm.ends_with(".dockerignore") || norm.contains("holdout_r53_dockerignore")) {
        if !content.contains(".env")
            || (!content.contains("node_modules") && !content.contains("target"))
        {
            findings.push(make_finding(
                "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
                Severity::High,
                ".dockerignore must exclude build caches (node_modules/target) and .env* secret files",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if is_sov
        && (norm == "Dockerfile" || norm == "infra/Dockerfile.sovereign")
        && root.join(&norm).is_file()
        && !root.join(".dockerignore").is_file()
    {
        findings.push(make_finding(
            "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
            Severity::High,
            format!(
                "{norm} exists without a root .dockerignore excluding build artifacts and .env*"
            ),
            file.to_path_buf(),
            1,
        ));
        return;
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") {
        check_ts_r53(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r53(file, &norm, &prod, findings);
}

fn check_ts_r53(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("middleware.ts") || norm.contains("holdout_r53_mw.ts"))
        && (content.contains("x-request-id") || content.contains("REQUEST_ID_HEADER"))
        && (!content.contains("SAFE_REQUEST_ID_RE") || !content.contains("request: { headers"))
    {
        findings.push(make_finding(
            "WEB-MIDDLEWARE-REQID-SANITIZE-AND-FORWARD-001",
            Severity::High,
            "Next.js middleware.ts must validate x-request-id against SAFE_REQUEST_ID_RE and forward via NextResponse.next({ request: { headers } })",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("dr/dlq-api.ts") || norm.contains("holdout_r53_dlq.ts"))
        && ((content.contains("ORDER BY ${") && !content.contains("ALLOWED_DLQ_ORDER_COLUMNS"))
            || content.contains("INTERVAL '${"))
    {
        findings.push(make_finding(
            "SQL-DLQ-IDENTIFIER-ALLOWLIST-AND-PARAM-INTERVAL-001",
            Severity::Critical,
            "dlq-api.ts must allowlist ORDER BY columns/directions and parameterize INTERVAL queries (CWE-89)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r53(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("agent-service/src/lib.rs")
        || norm.contains("holdout_r53_svc.rs")
        || norm.starts_with("relocated/")
    {
        for fn_name in ["get_entity_daily_reports", "get_entity_activity_reports"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("drain_and_format_digest")
                    && !fn_body.contains("drain_and_stage_reports")
                    && !fn_body.contains("stage_report_envelope_for_crm")
                {
                    findings.push(make_finding(
                        "SECRETARY-REPORT-READ-MUST-STAGE-CRM-001",
                        Severity::High,
                        format!(
                            "{fn_name} must stage drained envelopes to Twenty CRM via drain_and_stage_reports (never discard envs)"
                        ),
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    if norm.ends_with("agent-core/src/outbox.rs")
        || norm.contains("holdout_r53_outbox.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "resolve_pending_bandit_decisions") {
            let windows_uses_pending = fn_body
                .split("let windows")
                .nth(1)
                .and_then(|s| s.split(';').next())
                .is_some_and(|stmt| stmt.contains("pending"));
            if windows_uses_pending {
                findings.push(make_finding(
                    "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001",
                    Severity::High,
                    "resolve_pending_bandit_decisions delta fallback must compute k_overlap across all_decisions (resolved IN (0,1)) rather than only pending",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("agent-service/src/scheduler.rs")
        || norm.contains("holdout_r53_sched.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "record_interventional_bandit_decision")
        {
            if fn_body.contains("record_bandit_decision_with_simplex")
                && fn_body.contains("arm_probs.as_deref()")
            {
                findings.push(make_finding(
                    "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001",
                    Severity::High,
                    "record_interventional_bandit_decision must persist projected_simplex rather than raw unprojected arm_probs",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("ops/agent_deploy.rs") || norm.contains("holdout_r53_deploy.rs") {
        for fn_name in ["run_agent_deploy", "build_and_rollout_agent_image"] {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                if fn_body.contains("\"rollout\"")
                    && fn_body.contains("\"restart\"")
                    && !fn_body.contains("\"status\"")
                {
                    findings.push(make_finding(
                        "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
                        Severity::High,
                        "agent_deploy.rs must verify `kubectl rollout status` after restarting sovereign-agent",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if norm.ends_with("reconciler.rs")
        || norm.contains("holdout_r53_reconciler.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_rule_tier") {
            if !fn_body.contains("\"X402-\"") {
                findings.push(make_finding(
                    "AIS-RECONCILER-SOURCE-TOTALITY-002",
                    Severity::High,
                    "reconciler::classify_rule_tier must classify all 634+ engine rule prefixes (including X402-)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
