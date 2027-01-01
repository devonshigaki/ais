use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w78_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w78/models.ini"))
    {
        if let Some((_, rest)) = ctx.raw.split_once("[qwen35-35b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("reasoning-budget = 0") {
                emit_w78(
                    ctx,
                    findings,
                    "BURST-MOE-35B-DEFAULT-AND-ZERO-THINK-001",
                    Severity::High,
                    "models.ini [qwen35-35b-a3b] must set reasoning-budget = 0",
                );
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
    check_w78_crm_and_cursor(ctx, prod, findings);
    check_w78_burst_and_finops(ctx, prod, findings);
}

fn check_w78_crm_and_cursor(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-mcp/src/satellites.rs")
        || ctx.norm.ends_with("/w78/satellites.rs"))
        && prod.contains("fn sync_github_issues_to_crm_tasks")
        && (!prod.contains("starting_after") || !prod.contains("canonical_gh_task_prefix"))
    {
        emit_w78(
            ctx,
            findings,
            "CRM-TASK-SYNC-PAGINATED-PREFIX-DEDUP-001",
            Severity::High,
            "satellites.rs sync_github_issues_to_crm_tasks must paginate via starting_after and dedup via canonical_gh_task_prefix",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_crm.rs")
        || ctx.norm.ends_with("/w78/secretary_crm.rs"))
        && prod.contains("fn fetch_open_crm_tasks_with_cap")
        && (!prod.contains("starting_after")
            || !prod.contains("canonical_gh_task_prefix")
            || !prod.contains("body_md.trim().is_empty()"))
    {
        emit_w78(
            ctx,
            findings,
            "CRM-TASK-SYNC-PAGINATED-PREFIX-DEDUP-001",
            Severity::High,
            "secretary_crm.rs must paginate open tasks/reports, dedup canonical_gh_task_prefix, and prune blank-body tasks",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w78/autocode.rs"))
        && prod.contains("fn run_autocode_cycle")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if let Some(skip_pos) = span.find("SKIP_MAC_ACTIVE") {
                let adv_pos = span
                    .find("advance_portfolio_cursor_if_configured")
                    .or_else(|| span.find("save_portfolio_cursor"));
                if adv_pos.is_none_or(|p| p >= skip_pos) {
                    emit_w78(
                        ctx,
                        findings,
                        "AUTOCODE-SKIP-ADVANCES-PORTFOLIO-CURSOR-001",
                        Severity::High,
                        "autocode.rs run_autocode_cycle must advance portfolio cursor before returning SKIP_MAC_ACTIVE",
                    );
                    return;
                }
            }
        }
    }
}

fn check_w78_burst_and_finops(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w78/inference.rs"))
        && prod.contains("DEFAULT_BURST_MODEL")
        && (prod.contains("DEFAULT_BURST_MODEL: &str = \"gemma4-12b-it\"")
            || prod.contains("DEFAULT_BURST_MODEL: &str = \"qwen35-2b\""))
    {
        emit_w78(
            ctx,
            findings,
            "BURST-MOE-35B-DEFAULT-AND-ZERO-THINK-001",
            Severity::High,
            "agent-core DEFAULT_BURST_MODEL must promote 3B-active MoE qwen35-35b-a3b over slow dense gemma4-12b-it",
        );
        return;
    }
    if ((ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w78/gemini.rs"))
        && prod.contains("fn resolve_burst_model")
    {
        for span in extract_all_rust_fn_spans(prod, None, "resolve_burst_model") {
            let coder_pos = span.find("\"qwen3-coder-30b-a3b\"");
            let q35_pos = span.find("\"qwen35-35b-a3b\"");
            if coder_pos.is_some_and(|c| q35_pos.is_none_or(|q| c < q)) {
                emit_w78(
                    ctx,
                    findings,
                    "BURST-MOE-35B-DEFAULT-AND-ZERO-THINK-001",
                    Severity::High,
                    "gemini.rs resolve_burst_model must rank qwen35-35b-a3b ahead of qwen3-coder-30b-a3b",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-core/src/finops.rs")
        || ctx.norm.ends_with("/w78/finops.rs"))
        && prod.contains("fn evaluate_credit_burn_corridor")
    {
        for span in extract_all_rust_fn_spans(prod, None, "evaluate_credit_burn_corridor") {
            if span.contains("total_rem <= 0.0 || secs_left == 0")
                || !span.contains("UNCONFIGURED_GRANT")
            {
                emit_w78(
                    ctx,
                    findings,
                    "FINOPS-PRE-DEADLINE-DAYS-NONZERO-001",
                    Severity::High,
                    "finops.rs evaluate_credit_burn_corridor must separate UNCONFIGURED_GRANT from EXPIRED and preserve days_to_deadline pre-deadline",
                );
                return;
            }
        }
    }
}

fn emit_w78(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
