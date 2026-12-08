use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round98_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && ctx.norm.ends_with("user-patches.sh") {
        let is_full_proxy_patch = ctx.raw.contains("10587/inet") && ctx.raw.contains("10465/inet");
        if (is_full_proxy_patch
            && (!ctx.raw.contains("sieve_script garbage_to_trash")
                || !ctx.raw.contains("smtpd_starttls_timeout=")))
            || ctx.raw.contains("auth_penalty")
            || ctx.raw.contains("smtpd_timeout=30s")
        {
            findings.push(make_finding(
                "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
                Severity::High,
                "user-patches.sh must register Dovecot 2.4 sieve_script garbage_to_trash and smtpd_starttls_timeout= without removed auth_penalty or RFC-breaking smtpd_timeout=30s",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv {
        check_srv_r98(ctx, prod, findings);
    }

    if !is_agents {
        return;
    }

    check_agents_r98(ctx, prod, findings);
}

fn check_srv_r98(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "check_postscreen_and_dovecot") {
        if !fn_body.contains("validate_dovecot_sieve_before_active") {
            findings.push(make_finding(
                "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
                Severity::High,
                "check_postscreen_and_dovecot must verify doveconf -n registers sieve_script garbage_to_trash via validate_dovecot_sieve_before_active",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "validate_postfix_proxy_anvil_master") {
        if !fn_body.contains("smtpd_starttls_timeout=") {
            findings.push(make_finding(
                "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
                Severity::High,
                "validate_postfix_proxy_anvil_master must enforce smtpd_starttls_timeout= on 10465/10587 proxy listeners",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "check_twenty_crm_mail_channels") {
        if !fn_body.contains("freshcredit-org")
            || !fn_body.contains("validate_twenty_calendar_channels")
            || !fn_body.contains("Err(e)")
        {
            findings.push(make_finding(
                "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001",
                Severity::Critical,
                "check_twenty_crm_mail_channels must audit all awake entity-postgres namespaces, enforce calendarChannel SHARE_EVERYTHING checks, and never silently swallow psql errors",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_agents_r98(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "evict_stale_crm_index_records") {
        let low = fn_body.to_ascii_lowercase();
        if !low.contains("not like 'apollo:%'") {
            findings.push(make_finding(
                "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
                Severity::High,
                "evict_stale_crm_index_records must preserve `apollo:%` prospect deduplication tombstones via `record_id NOT LIKE 'apollo:%'`",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "run_lead_cursor_and_outbound_sweep",
        "sync_twenty_people_cursor",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !fn_body.contains("evict_stale_crm_index_records") {
                findings.push(make_finding(
                    "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
                    Severity::High,
                    "Twenty cursor sync must evict deleted CRM index rows on COMPLETED_PASS via evict_stale_crm_index_records",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "vet_inbound_lead_deterministically") {
        if (!fn_body.contains(".my.id") && !fn_body.contains("DISPOSABLE_DOMAIN_SUFFIXES"))
            || !fn_body.contains("SOVEREIGN_INTERNAL_DOMAINS")
        {
            findings.push(make_finding(
                "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
                Severity::High,
                "vet_inbound_lead_deterministically must reject disposable .my.id subdomains and all SOVEREIGN_INTERNAL_DOMAINS",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_lead_cursor_and_outbound_sweep") {
        if fn_body.contains("LEAD_OUTBOUND_SALES_DRAFT")
            && (!fn_body.contains("entity_legal_name")
                || !fn_body.contains("is_grounded_entity_outbound_draft"))
        {
            findings.push(make_finding(
                "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
                Severity::High,
                "run_lead_cursor_and_outbound_sweep must ground lead drafts with entity_legal_name and validate via is_grounded_entity_outbound_draft",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "build_role_routed_daily_digests") {
        if !fn_body.contains("latest_by_role") {
            findings.push(make_finding(
                "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
                Severity::High,
                "build_role_routed_daily_digests must compact repeated role heartbeats via latest_by_role",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_role_digests") {
        if !fn_body.contains("member_receives_commercial_sales_drafts") {
            findings.push(make_finding(
                "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
                Severity::High,
                "dispatch_daily_role_digests must gate LEAD_OUTBOUND_SALES_DRAFT delivery via member_receives_commercial_sales_drafts",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "member_receives_commercial_sales_drafts")
    {
        if !fn_body.contains("GovernanceTier::Observer")
            || !fn_body.contains("TeamUnit::ProductAdvisors")
        {
            findings.push(make_finding(
                "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
                Severity::High,
                "member_receives_commercial_sales_drafts must exclude GovernanceTier::Observer and TeamUnit::ProductAdvisors",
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
    fn round98_catches_crm_evict_lead_grounding_digest_sieve_and_twenty_multi_regressions() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/mail98.rs"),
            "relocated/mail98.rs",
            "fn check_postscreen_and_dovecot() { let _ = 1; }\nfn validate_postfix_proxy_anvil_master(m: &str) -> Result<(), String> { Ok(()) }\nfn check_twenty_crm_mail_channels() { let _ = \"freshcredit-com\"; }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv = Vec::new();
        check_round98_rules(&bad_srv, &mut f_srv);
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001"));
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001"));

        let clean_srv = RoundScanCtx::new(
            Path::new("relocated/mail98_ok.rs"),
            "relocated/mail98_ok.rs",
            "fn check_postscreen_and_dovecot() { let _ = validate_dovecot_sieve_before_active(\"\"); }\nfn validate_postfix_proxy_anvil_master(m: &str) -> Result<(), String> { let _ = m.contains(\"smtpd_starttls_timeout=\"); Ok(()) }\nfn check_twenty_crm_mail_channels() { let _ = (\"freshcredit-org\", validate_twenty_calendar_channels(\"\")); match Ok::<(), &str>(()) { Ok(_) => {}, Err(e) => { let _ = e; } } }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv_ok = Vec::new();
        check_round98_rules(&clean_srv, &mut f_srv_ok);
        assert!(f_srv_ok.is_empty());

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/ag98.rs"),
            "relocated/ag98.rs",
            "pub fn evict_stale_crm_index_records() { let _ = \"DELETE FROM crm_entity_index\"; }\npub fn vet_inbound_lead_deterministically() {}\npub fn build_role_routed_daily_digests() {}\npub async fn dispatch_daily_role_digests() {}\n",
            &ag,
        )
        .unwrap();
        let mut f_ag = Vec::new();
        check_round98_rules(&bad_ag, &mut f_ag);
        for code in [
            "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
            "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
            "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
        ] {
            assert!(
                f_ag.iter().any(|x| x.rule_code == code),
                "missing expected rule {code}"
            );
        }
    }
}
