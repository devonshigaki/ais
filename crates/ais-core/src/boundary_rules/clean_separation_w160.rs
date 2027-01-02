use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w160_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    // W160-001: lead_single.rs must use Twenty CRM `targetPersonId` (NOT `personId`) when creating
    // noteTargets so dossier notes actually attach to Person/Company timelines.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w160/lead_single.rs"))
        && prod.contains("fn attach_deep_dossier_note_to_twenty")
        && (!prod.contains("\"targetPersonId\"") || prod.contains("\"personId\": pid"))
    {
        emit(
            ctx,
            findings,
            "LEAD-TWENTY-NOTE-TARGET-FK-AND-UPSERT-W160-001",
            Severity::Critical,
            "lead_single.rs must link Twenty CRM noteTargets via targetPersonId/targetCompanyId and verify HTTP 2xx",
        );
    }

    // W160-002: lead_single.rs must defer cleanly on CriticalPreempt/LLM outage rather than writing
    // raw fallback dumps or DOSSIER_ATTACHED tombstones.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w160/lead_single.rs"))
        && prod.contains("fn run_deep_person_company_dossier_pass")
        && !prod.contains("deferred:llm_preempt_or_unavailable")
    {
        emit(
            ctx,
            findings,
            "LEAD-DEFER-ON-PREEMPT-AND-PRE-APOLLO-ORDER-W160-002",
            Severity::High,
            "lead_single.rs must defer on LLM preempt/unavailable instead of tombstoning raw unsynthesized fallback text",
        );
    }

    // W160-003: lead.rs is_gpu_slot_busy_err must match CriticalPreempt so review-media backfill
    // aborts immediately on the first preempt instead of spamming 25+ denied requests.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead.rs") || ctx.norm.contains("w160/lead.rs"))
        && prod.contains("fn is_gpu_slot_busy_err")
        && !prod.contains("CriticalPreempt")
    {
        emit(
            ctx,
            findings,
            "AGENT-MEDIA-BACKFILL-PREEMPT-BACKOFF-W160-003",
            Severity::High,
            "lead.rs is_gpu_slot_busy_err must recognize CriticalPreempt to stop preempt log storms",
        );
    }

    // W160-004: converge.rs cmd_supervise must poll running agent /health over HTTPS (User=shigaki89 safe).
    if (ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.contains("w160/converge.rs"))
        && prod.contains("pub fn cmd_supervise")
        && !prod.contains("poll_running_agent_ops_health")
    {
        emit(
            ctx,
            findings,
            "AGENT-SUPERVISOR-RUNNING-AGENT-OPS-HEALTH-W160-004",
            Severity::High,
            "converge.rs cmd_supervise must monitor running sovereign-agent /health and emit degraded telemetry",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
