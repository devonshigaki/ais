use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w159_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let relevant = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);
    if !relevant {
        return;
    }
    let prod = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);

    // W159-LEAD-001: lead_single.rs must stream HTML prefixes (read_bounded_text_prefix)
    // instead of aborting on >96KB enterprise homepages (e.g., upstart.com = 266KB).
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w159/lead_single.rs"))
        && prod.contains("fn fetch_deep_company_and_person_pages")
        && !prod.contains("read_bounded_text_prefix")
    {
        emit(
            ctx,
            findings,
            "LEAD-STREAMING-HTML-PREFIX-AND-DEEP-DISCOVERY-W159-001",
            Severity::High,
            "lead_single.rs must use streaming read_bounded_text_prefix (>=256KB) instead of fail-closed 64/96KB truncation",
        );
    }

    // W159-LEAD-002: scheduler.rs runs strictly 1 exhaustive deep-research lead per tick.
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.contains("w159/scheduler.rs"))
        && prod.contains("fn lead_batch_size_for_ledger")
        && prod.contains("return 3;")
    {
        emit(
            ctx,
            findings,
            "LEAD-SINGLE-DEEP-CADENCE-W159-002",
            Severity::High,
            "scheduler.rs lead_batch_size_for_ledger must process at most 1 exhaustive deep-research lead per tick",
        );
    }

    // W159-LEAD-003: crm_analytics.rs must apply orthogonal PersonaFunction multiplier
    // so HR/Culture/Design executives never inflate into HOT_ICP sales drafts.
    if (ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("w159/crm_analytics.rs"))
        && prod.contains("fn score_lead_deterministically")
        && !prod.contains("compute_persona_function_multiplier")
    {
        emit(
            ctx,
            findings,
            "LEAD-PERSONA-FUNCTION-MULTIPLIER-W159-003",
            Severity::High,
            "crm_analytics.rs score_lead_deterministically must apply compute_persona_function_multiplier",
        );
    }

    // W159-ROI-004: roi_calculator.rs must scale unverified mortgage annual_volume conservatively.
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/roi_calculator.rs")
        || ctx.norm.contains("w159/roi_calculator.rs"))
        && prod.contains("fn estimate_inputs_for_lead")
        && !prod.contains("is_mortgage")
    {
        emit(
            ctx,
            findings,
            "LEAD-ROI-CONSERVATIVE-MORTGAGE-VOLUME-W159-004",
            Severity::High,
            "roi_calculator.rs must use conservative default annual_volume for unverified mortgage leads",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
