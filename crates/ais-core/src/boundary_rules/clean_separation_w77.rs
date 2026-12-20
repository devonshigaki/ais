use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w77_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w77/models.ini"))
    {
        if let Some((_, rest)) = ctx.raw.split_once("[deepseek-r1-qwen3-8b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if sec.contains("ngl = 99") {
                emit_w77(
                    ctx,
                    findings,
                    "LOCAL-BURST-SINGLE-MOE-RESIDENCY-001",
                    Severity::High,
                    "models.ini [deepseek-r1-qwen3-8b] must omit ngl = 99 for auto-fit alongside :8090",
                );
                return;
            }
        }
        if let Some((_, rest)) = ctx.raw.split_once("[qwen36-35b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("reasoning-budget = 0") {
                emit_w77(
                    ctx,
                    findings,
                    "LOCAL-BURST-SINGLE-MOE-RESIDENCY-001",
                    Severity::High,
                    "models.ini [qwen36-35b-a3b] must set reasoning-budget = 0",
                );
                return;
            }
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if !(ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core)) {
        return;
    }
    check_w77_agents_ops_and_residency(ctx, prod, findings);
    check_w77_agents_net_and_gpu(ctx, prod, findings);
}

fn check_w77_agents_ops_and_residency(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w77/lead_single.rs"))
        && prod.contains("fn query_free_public_api_signals")
        && !prod.contains("stage1_osint_eligible")
    {
        emit_w77(
            ctx,
            findings,
            "OPS-RICE-CASCADE-STAGE-GATE-001",
            Severity::High,
            "lead_single.rs must gate free public OSINT fan-out behind stage1_osint_eligible",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/crm_hygiene.rs")
        || ctx.norm.ends_with("/w77/crm_hygiene.rs"))
        && prod.contains("fn run_lead_cursor_and_outbound_sweep")
        && !prod.contains("should_skip_completed_crm_pass")
    {
        emit_w77(
            ctx,
            findings,
            "OPS-RICE-CASCADE-STAGE-GATE-001",
            Severity::High,
            "crm_hygiene.rs must enforce delta/cooldown quiescence via should_skip_completed_crm_pass",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w77/scheduler.rs"))
        && prod.contains("fn process_due_outbox_jobs_full")
    {
        for span in extract_all_rust_fn_spans(prod, None, "process_due_outbox_jobs_full") {
            if span.contains("xyz_store: Option<&OutboxStore>") {
                emit_w77(
                    ctx,
                    findings,
                    "ENCLAVE-OUTBOX-NO-RAW-STORE-BLEED-001",
                    Severity::Critical,
                    "scheduler.rs must pass immutable PublishedXyzSlugSet instead of raw xyz_store: Option<&OutboxStore>",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w77/autocode.rs"))
        && prod.contains("fn run_local_tool_loop_inner")
        && (prod.contains("unwrap_or(\"qwen25-coder-14b\")")
            || !prod.contains("resolve_single_resident_burst_model"))
    {
        emit_w77(
            ctx,
            findings,
            "LOCAL-BURST-SINGLE-MOE-RESIDENCY-001",
            Severity::High,
            "autocode.rs must pin a single warm MoE per task via resolve_single_resident_burst_model",
        );
    }
}
fn check_w77_agents_net_and_gpu(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-service/src/lib.rs")
        || ctx.norm.ends_with("/w77/service_lib.rs"))
        && prod.contains("fn run_server")
        && (!prod.contains("Ipv4Addr::UNSPECIFIED") || !prod.contains("pool_idle_timeout"))
    {
        emit_w77(
            ctx,
            findings,
            "MCP-GOV-IPV4-AND-GPU-429-BACKOFF-001",
            Severity::High,
            "agent-service run_server HTTP client must bind Ipv4Addr::UNSPECIFIED and pool_idle_timeout",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.ends_with("/w77/research_gov.rs"))
        && prod.contains("fn fetch_usaspending_awards")
        && !prod.contains("chars().count() < 3")
    {
        emit_w77(
            ctx,
            findings,
            "MCP-GOV-IPV4-AND-GPU-429-BACKOFF-001",
            Severity::Medium,
            "research_gov.rs fetch_usaspending_awards must guard keywords shorter than 3 chars",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead.rs") || ctx.norm.ends_with("/w77/lead.rs"))
        && prod.contains("fn backfill_missing_media_for_review_drafts_with_lease")
        && !prod.contains("is_gpu_slot_busy_err")
    {
        emit_w77(
            ctx,
            findings,
            "MCP-GOV-IPV4-AND-GPU-429-BACKOFF-001",
            Severity::Medium,
            "lead.rs media backfill must short-circuit on GPU-busy HTTP 429 via is_gpu_slot_busy_err",
        );
    }
}

fn emit_w77(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
