use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round92_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && prod.contains("fn is_valid_governor_tenant") {
        let lower = prod.to_ascii_lowercase();
        if lower.contains("boardchair")
            || lower.contains("boardobserver")
            || lower.contains("teamroster")
            || lower.contains("salesadvisors")
        {
            findings.push(make_finding(
                "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001",
                Severity::Critical,
                "shigaki-srv host governor must remain governance-blind (zero board/officer/team roster rules on bare-metal server)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if !is_agents {
        return;
    }

    if prod.contains("pub fn stage_person_followup_task_for_crm") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_person_followup_task_for_crm") {
            if !fn_body.contains("select_commercial_advisor_assignee") {
                findings.push(make_finding(
                    "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
                    Severity::High,
                    "stage_person_followup_task_for_crm must route commercial leads via select_commercial_advisor_assignee (never Board Chair)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub fn select_scope_assignee") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "select_scope_assignee") {
            if !fn_body.contains("BoardObserver") {
                findings.push(make_finding(
                    "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
                    Severity::High,
                    "select_scope_assignee must explicitly exclude GovernanceSeat::BoardObserver and Advisors from officer task assignment",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if prod.contains("pub fn from_env_for") && prod.contains("struct SingleEntityKeyring") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "from_env_for") {
            if !fn_body.contains("ZeroHumanEyesEnclave") {
                findings.push(make_finding(
                    "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
                    Severity::Critical,
                    "SingleEntityKeyring::from_env_for must hard-disable CRM/Sign/Cal endpoints for ZeroHumanEyesEnclave (DAO LLC)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn verify_ai_bearer") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_ai_bearer") {
            if !fn_body.contains("ZeroHumanEyesEnclave") {
                findings.push(make_finding(
                    "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
                    Severity::Critical,
                    "ai_gateway::verify_ai_bearer must return 403 Forbidden for ZeroHumanEyesEnclave",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    check_round92_secretary_and_crm(ctx, prod, findings);
}

fn check_round92_secretary_and_crm(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn parse_secretary_header_lines") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "parse_secretary_header_lines") {
            if !fn_body.contains("extract_clean_secretary_body")
                || !fn_body.contains("decode_rfc2047_words")
            {
                findings.push(make_finding(
                    "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
                    Severity::Critical,
                    "parse_secretary_header_lines must decode RFC 2047 headers and multipart/QP/base64 MIME bodies via extract_clean_secretary_body",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("async fn synthesize_secretary_reply") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "synthesize_secretary_reply") {
            if fn_body.contains("\"qwen35-4b\"") {
                findings.push(make_finding(
                    "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
                    Severity::Critical,
                    "synthesize_secretary_reply must not hardcode \"qwen35-4b\" (VRAM OOM on co-resident 2 GiB Kepler GPUs); pass None for resident qwen35-2b",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub fn stage_report_envelope_for_crm") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_report_envelope_for_crm") {
            let task_raw_slice = fn_body
                .split("let task_raw")
                .nth(1)
                .and_then(|s| s.split(';').next())
                .unwrap_or("");
            if task_raw_slice.contains("{utc_day}") || !fn_body.contains("ZeroHumanEyesEnclave") {
                findings.push(make_finding(
                    "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
                    Severity::High,
                    "stage_report_envelope_for_crm must use day-invariant AGENT_ROLLUP task keys (no {utc_day}) and skip ZeroHumanEyesEnclave",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub async fn reconcile_crm_self_cleanup") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "reconcile_crm_self_cleanup") {
            if fn_body.contains("HeavyInferenceLease") || fn_body.contains("chat_json_schema") {
                findings.push(make_finding(
                    "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
                    Severity::High,
                    "reconcile_crm_self_cleanup must remain 100% deterministic Rust with zero LLM calls",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub async fn dispatch_daily_priority_reminders") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_priority_reminders") {
            if !fn_body.contains("claim_secretary_reminder_slot")
                || !fn_body.contains("BoardObserver")
            {
                findings.push(make_finding(
                    "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
                    Severity::High,
                    "dispatch_daily_priority_reminders must enforce SQLite 24h cooldown via claim_secretary_reminder_slot and exclude BoardObserver",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub async fn evaluate_systemone_triage") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_systemone_triage") {
            if !fn_body.contains("is_local_inference_url")
                || fn_body.contains("/v1/chat/completions")
            {
                findings.push(make_finding(
                    "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
                    Severity::High,
                    "evaluate_systemone_triage must enforce local-only /v1/systemone zero-decode endpoint with deterministic Rust fallback",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round92_catches_governance_enclave_oom_cleanup_and_throttle_regressions() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/gov92.rs"),
            "relocated/gov92.rs",
            "fn is_valid_governor_tenant(e: &str) -> bool { let _ = GovernanceSeat::BoardChair; true }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv = Vec::new();
        check_round92_rules(&bad_srv, &mut f_srv);
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001"));

        let bad_crm = RoundScanCtx::new(
            Path::new("relocated/sec_crm92.rs"),
            "relocated/sec_crm92.rs",
            "pub fn select_scope_assignee() { let _ = 1; }\npub fn stage_person_followup_task_for_crm() { let _ = select_scope_assignee(); }\npub fn stage_report_envelope_for_crm() { let task_raw = format!(\"t|{utc_day}\"); }\n",
            &ag,
        )
        .unwrap();
        let mut f_crm = Vec::new();
        check_round92_rules(&bad_crm, &mut f_crm);
        assert!(f_crm
            .iter()
            .any(|x| x.rule_code == "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001"));
        assert!(f_crm
            .iter()
            .any(|x| x.rule_code == "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001"));

        let bad_sec = RoundScanCtx::new(
            Path::new("relocated/sec92.rs"),
            "relocated/sec92.rs",
            "fn parse_secretary_header_lines() { let _ = 1; }\nasync fn synthesize_secretary_reply() { let m = Some(\"qwen35-4b\"); }\npub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\n",
            &ag,
        )
        .unwrap();
        let mut f_sec = Vec::new();
        check_round92_rules(&bad_sec, &mut f_sec);
        assert!(f_sec
            .iter()
            .any(|x| x.rule_code == "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001"));
        assert!(f_sec
            .iter()
            .any(|x| x.rule_code == "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001"));
    }
}
