use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_2hop_helpers, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round40_rules(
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
        || !norm_rel.ends_with(".rs")
    {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r40_");
    if !is_agents {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_twenty_schema_and_webhook_r40(file, &norm_rel, &prod, findings);
    check_secretary_crm_mediator_and_dedup_r40(file, &norm_rel, &prod, findings);
}

fn check_twenty_schema_and_webhook_r40(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crm_hygiene.rs") || rel_str.contains("holdout_r40_twenty") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "content_object_specs") {
            if !fn_body.contains("loggedPropensity")
                || !fn_body.contains("armProbs")
                || !fn_body.contains("agent_report_object_spec")
            {
                findings.push(make_finding(
                    "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
                    Severity::Critical,
                    "Twenty CRM content_object_specs must declare loggedPropensity, armProbs, and agentReport schema",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_twenty_content_schema") {
            if !fn_body.contains("agentReport") || !fn_body.contains("armProbs") {
                findings.push(make_finding(
                    "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
                    Severity::High,
                    "verify_twenty_content_schema must verify agentReport and socialPost.armProbs fields",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("lead.rs") || rel_str.contains("holdout_r40_lead") {
        for fn_body in
            extract_all_rust_fn_spans_with_2hop_helpers(prod, None, "stage_campaign_in_twenty_crm")
        {
            if fn_body.contains("/rest/socialPosts") && !fn_body.contains("!st.is_success()") {
                findings.push(make_finding(
                    "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
                    Severity::High,
                    "stage_campaign_in_twenty_crm must fail closed when POST /rest/socialPosts returns non-2xx",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("agent-service/src/lib.rs") || rel_str.contains("holdout_r40_webhook") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_twenty_approval") {
            if !fn_body.contains("complete_crm_task_from_webhook") || !fn_body.contains("\"API\"") {
                findings.push(make_finding(
                    "TWENTY-WEBHOOK-ECHO-GUARD-001",
                    Severity::High,
                    "webhook_twenty_approval must ignore API-originated task.updated echoes and complete tracked tasks via complete_crm_task_from_webhook",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_server") {
            if fn_body.contains("flush_staged_crm_activities") {
                findings.push(make_finding(
                    "SECRETARY-CRM-SOLE-MEDIATOR-001",
                    Severity::High,
                    "60s bg_reporter loop must only stage to SQLite; never flush Twenty CRM HTTP directly",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_secretary_crm_mediator_and_dedup_r40(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_agent_roles_non_sec =
        rel_str.contains("agent-roles/") && !rel_str.ends_with("secretary_crm.rs");
    if (is_agent_roles_non_sec || rel_str.contains("holdout_r40_bypass"))
        && (prod.contains("/rest/tasks")
            || prod.contains("/rest/taskTargets")
            || prod.contains("/rest/agentReports"))
    {
        findings.push(make_finding(
            "SECRETARY-CRM-SOLE-MEDIATOR-001",
            Severity::Critical,
            "Only Secretary (secretary_crm.rs with SecretaryCapability) may project tasks/agentReports to Twenty CRM",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("secretary_crm.rs") || rel_str.contains("holdout_r40_sec_crm") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "flush_staged_crm_activities") {
            if !fn_body.contains("SecretaryCapability")
                || !fn_body.contains("list_pending_crm_activities")
                || !fn_body.contains("mark_crm_activity_synced")
            {
                findings.push(make_finding(
                    "CRM-REPORT-IDEMPOTENT-DEDUP-001",
                    Severity::High,
                    "flush_staged_crm_activities must require SecretaryCapability and project strictly via crm_activity_links dedup ledger",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_report_envelope_for_crm") {
            if !fn_body.contains("defang_email_for_crm") || !fn_body.contains("stage_crm_activity")
            {
                findings.push(make_finding(
                    "CRM-REPORT-IDEMPOTENT-DEDUP-001",
                    Severity::High,
                    "stage_report_envelope_for_crm must defang emails/URLs and deduplicate via stage_crm_activity",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
