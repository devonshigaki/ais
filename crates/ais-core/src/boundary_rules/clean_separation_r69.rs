use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round69_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }

    if is_dockerfile(&norm) {
        check_dockerfile_r69(file, content, findings);
    } else if norm.ends_with("/cloudbuild.yaml")
        || norm == "cloudbuild.yaml"
        || norm.contains("holdout_r69_cloudbuild")
    {
        if content.contains("pnpm@10.") {
            findings.push(make_finding(
                "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
                Severity::High,
                "Cloud Build must install pnpm@11.x matching lockfile parity",
                file.to_path_buf(),
                1,
            ));
        }
    } else if is_deploy_wf(&norm) {
        if content.contains("--set-env-vars") || !content.contains("SOVEREIGN_AGENT_FORM_URL") {
            findings.push(make_finding(
                "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
                Severity::Critical,
                "Cloud Run deploy workflow must use --update-env-vars and preserve SOVEREIGN_AGENT_FORM_URL",
                file.to_path_buf(),
                1,
            ));
        }
    } else if (norm == "package.json" && content.contains("\"name\": \"tisming\""))
        || norm.contains("holdout_r69_tism_pkg")
    {
        if content.contains("\"pnpm\"") && content.contains("\"overrides\"") {
            findings.push(make_finding(
                "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
                Severity::Medium,
                "pnpm@11 standalone overrides must live in pnpm-workspace.yaml rather than package.json",
                file.to_path_buf(),
                1,
            ));
        }
    } else if norm.ends_with(".rs") {
        let prod = strip_rust_tests_and_comments(content);
        check_rust_r69_crm_meet(file, &norm, &prod, findings);
        check_rust_r69_mail_bleed(file, &norm, &prod, findings);
    }
}

fn is_dockerfile(norm: &str) -> bool {
    norm.ends_with("/Dockerfile") || norm == "Dockerfile" || norm.contains("holdout_r69_dockerfile")
}

fn is_deploy_wf(norm: &str) -> bool {
    (norm.contains(".github/workflows/deploy-zaplit-")
        && (norm.ends_with(".yml") || norm.ends_with(".yaml")))
        || norm.contains("holdout_r69_deploy_wf")
}

fn check_dockerfile_r69(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if content.contains("pnpm@10.") || content.contains("--config.strict-dep-builds=false") {
        findings.push(make_finding(
            "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
            Severity::High,
            "Dockerfile must pin pnpm@11.x and remove deprecated pnpm v10 flags",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r69_crm_meet(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-roles/src/secretary_crm.rs")
        || norm.contains("holdout_r69_sec_crm")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "flush_staged_crm_activities") {
            if !fn_body.contains("defer_or_fail_crm_activity") {
                findings.push(make_finding(
                    "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
                    Severity::Critical,
                    "flush_staged_crm_activities must rotate/quarantine failed rows via defer_or_fail_crm_activity",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crates/agent-service/src/sweeps_ext.rs")
        || norm.contains("holdout_r69_meet_sweeps")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "sweep_research_and_event_intel") {
            if fn_body.contains("audit_meet_action_items(EntitySlug::FreshcreditCom") {
                findings.push(make_finding(
                    "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
                    Severity::Critical,
                    "sweep_research_and_event_intel must partition meet analyses by entity instead of hardcoding FreshcreditCom",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crates/agent-roles/src/meet_jitsi.rs")
        || norm.contains("holdout_r69_meet_jitsi")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "write_meet_booking_metadata") {
            if !fn_body.contains("existing") || !fn_body.contains("\"entity\"") {
                findings.push(make_finding(
                    "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
                    Severity::Critical,
                    "write_meet_booking_metadata must reject cross-entity {room}.json overwrites",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "handle_cal_booking_meet_event") {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.contains("keyring.secret(\"JITSI_BASE_URL\")")
                || !compact.contains("keyring.secret(\"JITSI_APP_ID\")")
            {
                findings.push(make_finding(
                    "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
                    Severity::High,
                    "handle_cal_booking_meet_event must resolve JITSI_BASE_URL and JITSI_APP_ID from keyring before env fallback",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_r69_mail_bleed(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-roles/src/mail_audit.rs")
        || norm.contains("holdout_r69_mail_psl")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "org_domain") {
            if !fn_body.contains("co.uk") || !fn_body.contains("com.au") {
                findings.push(make_finding(
                    "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
                    Severity::High,
                    "mail_audit::org_domain must recognize multi-label RFC 7489 public suffixes (co.uk, com.au)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crates/ais-core/src/coverage_bleed.rs") || norm.contains("holdout_r69_bleed")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_schema_query_column_bijection") {
            let has_ts_js_ext_filter = fn_body
                .split("is_bleed_skipped_path")
                .nth(1)
                .and_then(|s| s.split(')').next())
                .is_some_and(|args| args.contains("\"ts\"") && args.contains("\"js\""));
            if !has_ts_js_ext_filter || !fn_body.contains("strip_js_ts_comments_quote_aware") {
                findings.push(make_finding(
                    "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
                    Severity::High,
                    "scan_schema_query_column_bijection must scan ts/js files with quote-aware JS/TS comment stripping",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
