use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round124_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_agents && ctx.norm.ends_with("Cargo.toml") {
        let is_agents_ws = !ctx.raw.contains("crates/fresh-protocol-spec")
            && (ctx.raw.contains("crates/agent-service")
                || ctx.raw.contains("crates/agent-core")
                || ctx.raw.contains("sovereign-agent-service"));
        if is_agents_ws
            && (ctx.raw.contains("freshcredit-libsql-local")
                || ctx.raw.contains("blockchain-client"))
        {
            findings.push(make_finding(
                "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
                Severity::Critical,
                "agents workspace must bind via fresh-protocol-spec rather than freshcredit-libsql-local or blockchain-client",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if is_srv
        && (ctx.norm.ends_with("06-blockchain.yaml") || ctx.norm.ends_with("04-libsql.yaml"))
        && ctx.raw.contains("substrate-node-eve")
        && (!ctx.raw.contains("--rpc-cors=none") || !ctx.raw.contains("runAsNonRoot: true"))
    {
        findings.push(make_finding(
            "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
            Severity::Critical,
            "substrate-node-eve in namespace zaplit must enforce --rpc-cors=none and runAsNonRoot: true",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if !is_agents {
        return;
    }

    check_crm_and_external_lock_r124(ctx, prod, findings);
    check_daily7_and_ui_auth_r124(ctx, prod, findings);
}

fn check_crm_and_external_lock_r124(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn verify_twenty_content_schema") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "verify_twenty_content_schema")
        {
            if (fn_body.contains("nurtureEmail") || fn_body.contains("Ok(16)"))
                && !fn_body.contains("leadTier")
            {
                findings.push(make_finding(
                    "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001",
                    Severity::Critical,
                    "verify_twenty_content_schema must verify person.leadTier so stale 16-object watermarks heal lead scoring fields",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn heal_twenty_crm_cell") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "heal_twenty_crm_cell")
        {
            if !fn_body.contains("REQUIRED_TWENTY_SCHEMA_CHECKS as u64") {
                findings.push(make_finding(
                    "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001",
                    Severity::Critical,
                    "heal_twenty_crm_cell must gate watermark skip on processed_count >= REQUIRED_TWENTY_SCHEMA_CHECKS as u64",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn audit_person_backlog_record") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "audit_person_backlog_record")
        {
            if !fn_body.contains("classify_twenty_person_stage_a") {
                findings.push(make_finding(
                    "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001",
                    Severity::Critical,
                    "audit_person_backlog_record must quarantine noise via Stage A before spending Apollo credits",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn is_nurture_subdomain_ready") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "is_nurture_subdomain_ready")
        {
            if fn_body.contains("None => true") || !fn_body.contains("is_external_contact_allowed")
            {
                findings.push(make_finding(
                    "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
                    Severity::Critical,
                    "is_nurture_subdomain_ready must fail closed (never None => true) and enforce is_external_contact_allowed()",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn send_entity_nurture_email_with_cap") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "send_entity_nurture_email_with_cap",
        ) {
            if !fn_body.contains("is_external_contact_allowed") {
                findings.push(make_finding(
                    "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
                    Severity::Critical,
                    "send_entity_nurture_email_with_cap must enforce keyring.is_external_contact_allowed() before SMTP delivery",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_daily7_and_ui_auth_r124(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn emit_entity_seven_hitl_reports") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "emit_entity_seven_hitl_reports",
        ) {
            let has_all_seven = [
                "DailyLeadAndCrmReview",
                "DailySocialAndContent",
                "DailyTasksAndApprovals",
                "DailyServerGpuAndChain",
                "DailyEmailAndDeliverability",
                "DailyFinancialAndLegal",
                "DailyAgentActivityLedger",
            ]
            .iter()
            .all(|k| fn_body.contains(k));
            if !has_all_seven {
                findings.push(make_finding(
                    "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
                    Severity::Critical,
                    "emit_entity_seven_hitl_reports must emit all 7 daily HITL ReportKind categories",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for handler in ["zaplit_overview_api", "zaplit_protocol_anchor_check"] {
        if prod.contains(&format!("fn {handler}")) {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, handler) {
                if !fn_body.contains("verify_reports_bearer") {
                    findings.push(make_finding(
                        "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
                        Severity::Critical,
                        "Zaplit control-plane API handlers must enforce verify_reports_bearer",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}
