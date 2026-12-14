use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round149_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv
        && (ctx.norm.ends_with("infra/mail/user-patches.sh")
            || ctx.norm.contains("r149/user-patches.sh"))
    {
        for line in ctx.raw.lines() {
            let trimmed = line.trim();
            if trimmed.contains("user=drafts-")
                && (!trimmed.starts_with("Drafts ")
                    || trimmed.contains(" x")
                    || trimmed.contains(" e")
                    || trimmed.contains(" k")
                    || trimmed.contains(" t")
                    || trimmed.contains(" s"))
            {
                findings.push(make_finding(
                    "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001",
                    Severity::Critical,
                    "user-patches.sh must scope drafts-* master users strictly to Drafts mailbox with non-destructive lwi rights",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if !is_ag {
        return;
    }

    // 1. AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001
    if (ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r149/secretary_imap.rs"))
        && ((prod.contains("fn append_draft_over_imap_stream")
            && !prod.contains("starts_with(\"drafts-\")"))
            || (prod.contains("fn append_draft_to_mailbox_imaps")
                && (!prod.contains("SalesAdvisors") || !prod.contains("BoardObserver"))))
    {
        findings.push(make_finding(
            "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001",
            Severity::Critical,
            "secretary_imap Drafts APPEND must require drafts-* master user and restrict targets to SalesAdvisors/BoardSecretary (excluding BoardObserver)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    // 2. AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001
    if (ctx.norm.ends_with("agent-roles/src/board_governance.rs")
        || ctx.norm.contains("r149/board_governance.rs"))
        && ((prod.contains("fn first_monday_of_month_utc") && !prod.contains("days_in_month"))
            || (prod.contains("fn build_30day_board_update_draft")
                && (!prod.contains("## 1. Product")
                    || !prod.contains("## 2. Development")
                    || !prod.contains("## 3. Burn & Resources")
                    || !prod.contains("## 4. New Deals & Big News")
                    || !prod.contains("## 5. Important Follow-Ups"))))
    {
        findings.push(make_finding(
            "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001",
            Severity::High,
            "board_governance.rs must bound first_monday_of_month_utc and include all 5 department sections in 30-Day Board Update drafts",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.contains("r149/secretary_tunnel.rs"))
        && prod.contains("fn dispatch_post_meeting_recaps")
        && !prod.contains("[\"summary\"][\"action_items\"]")
    {
        findings.push(make_finding(
            "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001",
            Severity::High,
            "dispatch_post_meeting_recaps must extract nested summary.action_items from Whisper transcript JSON",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    // 3. AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001
    if (ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r149/crm_hygiene.rs"))
        && prod.contains("fn audit_person_backlog_record")
        && !prod.contains("is_malformed_principal_email")
    {
        findings.push(make_finding(
            "AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001",
            Severity::High,
            "crm_hygiene audit_person_backlog_record must scrub malformed CardDAV /principal/ primaryEmail strings",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    // 4. AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001
    if (ctx.norm.ends_with("agent-mcp/src/satellites.rs")
        || ctx.norm.contains("r149/satellites.rs"))
        && ((prod.contains("fn ensure_documenso_4stage_templates")
            && (prod.contains("/api/v2/template/create")
                || prod.contains("/envelope/distribute")
                || !prod.contains("/api/v2/envelope/create")))
            || (prod.contains("fn run_8satellite_integration_canary")
                && !prod.contains("SATELLITE-CANARY-001")))
    {
        findings.push(make_finding(
            "AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001",
            Severity::High,
            "satellites.rs must seed Documenso 4-stage templates via /api/v2/envelope/create and emit SATELLITE-CANARY-001 telemetry on failure",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
