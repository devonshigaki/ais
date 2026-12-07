use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round94_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && prod.contains("fn validate_twenty_channels") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "validate_twenty_channels") {
            if !fn_body.contains("isContactAutoCreationEnabled") || !fn_body.contains("secretary@")
            {
                findings.push(make_finding(
                    "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
                    Severity::Critical,
                    "validate_twenty_channels must reject isContactAutoCreationEnabled=t (CRM spam loop) and secretary@ sync leakage",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if !is_agents {
        return;
    }

    if (prod.contains("fn canonical_mailboxes") || prod.contains("fn default_roster_for_entity"))
        && prod.contains("lynne.advisor@")
    {
        findings.push(make_finding(
            "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
            Severity::Critical,
            "canonical_mailboxes and default_roster_for_entity must never retain unprovisioned lynne.advisor@ placeholders",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_priority_reminders") {
        if !fn_body.contains("\"assigneeId\"") || !fn_body.contains("GovernanceTier::Advisor") {
            findings.push(make_finding(
                "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
                Severity::High,
                "dispatch_daily_priority_reminders must enforce task assigneeId ownership and exclude Advisor tier from Officer P1 system escalations",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if !fn_body.contains("release_secretary_reminder_slots") {
            findings.push(make_finding(
                "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
                Severity::High,
                "dispatch_daily_priority_reminders must release claimed reminder slots if SMTPS delivery fails",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_role_digests") {
        if !fn_body.contains("release_daily_digest_send") {
            findings.push(make_finding(
                "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
                Severity::High,
                "dispatch_daily_role_digests must release daily_digest_sent claim if SMTPS delivery fails",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "send_entity_sms_with_cap") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("st.as_u16()!=401") {
            findings.push(make_finding(
                "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
                Severity::High,
                "send_entity_sms_with_cap must allow Brevo transactional SMS fallback on any non-2xx Twilio status (not just 401)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    check_round94_calendar_probe_and_webhooks(ctx, prod, findings);
}

fn check_round94_calendar_probe_and_webhooks(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_calendar_meeting_reminders") {
        let guest_tail = fn_body.rsplit("ext_guests").next().unwrap_or("");
        if !fn_body.contains("authorize_email")
            || guest_tail.contains("?jwt=")
            || guest_tail.contains("mint_jitsi_moderator_jwt")
        {
            findings.push(make_finding(
                "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
                Severity::Critical,
                "dispatch_calendar_meeting_reminders must verify internal hosts via authorize_email and never leak ?jwt= moderator tokens to external guests",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "emit_probe_degradation") {
        if fn_body.contains("Satellite Probe Degraded (") {
            findings.push(make_finding(
                "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
                Severity::High,
                "emit_probe_degradation must emit probe-canonical titles so P3 recovery auto-closes degraded tasks instead of colliding on Satellite Probe Degraded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "spawn_cold_role_sweeps_loop") {
        if fn_body.contains("run_entity_billing_sweep") && !fn_body.contains("ZeroHumanEyesEnclave")
        {
            findings.push(make_finding(
                "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
                Severity::High,
                "spawn_cold_role_sweeps_loop must skip run_entity_billing_sweep for ZeroHumanEyesEnclave",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_documenso") {
        if !fn_body.contains("stage_report_envelope_for_crm") {
            findings.push(make_finding(
                "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
                Severity::High,
                "webhook_documenso must stage agreement events directly via stage_report_envelope_for_crm",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_eod_email_audit") {
        if !fn_body.contains("triage_inbound_communication") {
            findings.push(make_finding(
                "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
                Severity::High,
                "run_entity_eod_email_audit must triage borderline external SLA items through SystemOneDecisionClient::triage_inbound_communication",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round94_catches_placeholder_assignee_rollback_jwt_probe_and_webhook_regressions() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/mail94.rs"),
            "relocated/mail94.rs",
            "pub fn validate_twenty_channels(rows: &str) -> Result<(), String> { Ok(()) }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv = Vec::new();
        check_round94_rules(&bad_srv, &mut f_srv);
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001"));

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/ag94.rs"),
            "relocated/ag94.rs",
            "pub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\npub async fn send_entity_sms_with_cap() { if st.as_u16() != 401 { return Err(e); } }\npub async fn dispatch_calendar_meeting_reminders() { let ext_guests = vec![]; for g in ext_guests { let u = \"?jwt=1\"; } }\nfn emit_probe_degradation() { let t = \"Satellite Probe Degraded (\"; }\nasync fn webhook_documenso() { let _ = report_tx.try_send(env); }\npub async fn run_entity_eod_email_audit() { let _ = 1; }\n",
            &ag,
        )
        .unwrap();
        let mut f_ag = Vec::new();
        check_round94_rules(&bad_ag, &mut f_ag);
        for code in [
            "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
            "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
            "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
            "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
            "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
        ] {
            assert!(
                f_ag.iter().any(|x| x.rule_code == code),
                "missing expected rule {code}"
            );
        }
    }
}
