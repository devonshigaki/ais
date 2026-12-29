use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round146_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_ag {
        check_agents_round146(ctx, prod, findings);
    }
    if is_srv {
        check_srv_round146(ctx, prod, findings);
    }
}

fn check_agents_round146(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("agent-loop/src/main.rs")
        || ctx.norm.contains("r146/agent_loop_main.rs"))
        && prod.contains("--portfolio")
        && !prod.contains("select_next_portfolio_index")
    {
        findings.push(make_finding(
            "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001",
            Severity::High,
            "agent-loop --portfolio must use persisted 1-repo-per-tick select_next_portfolio_index cursor to prevent 1800s systemd timeout",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r146/autocode.rs"))
        && prod.contains("fn run_autocode_cycle")
        && (!prod.contains("effective_daily_usd_cap")
            || !prod.contains("StallDetector")
            || !prod.contains("portfolio_spend_24h_usd"))
    {
        findings.push(make_finding(
            "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001",
            Severity::High,
            "autocode.rs must enforce portfolio_spend_24h_usd / effective_daily_usd_cap degradation and StallDetector escalation",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-core/src/agent_store.rs")
        || ctx.norm.contains("r146/agent_store.rs"))
        && prod.contains("struct AgentStore")
        && (!prod.contains("journal_mode=WAL")
            || !prod.contains("journal_size_limit")
            || !prod.contains("is_valid_agent_db_slug")
            || !prod.contains("fts5"))
    {
        findings.push(make_finding(
            "AI-AGENT-ISOLATED-WAL-STORE-AND-DR-SLUG-001",
            Severity::Critical,
            "AgentStore must enforce WAL + journal_size_limit, DR-bijective is_valid_agent_db_slug, and FTS5 exemplar storage",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("agent-service/src/zaplit_ui.rs")
        || ctx.norm.contains("r146/zaplit_ui.rs")
    {
        for fn_name in [
            "zaplit_agents_list_api",
            "zaplit_agent_control_api",
            "zaplit_agent_trace_api",
            "zaplit_reviews_list_api",
            "zaplit_review_decision_api",
        ] {
            for b in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !b.contains("enforce_sec_fetch_site_local")
                    || !b.contains("resolve_zaplit_api_entity")
                    || !b.contains("verify_reports_bearer")
                    || !b.contains("no_store_api_headers")
                {
                    findings.push(make_finding(
                        "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001",
                        Severity::Critical,
                        format!("{fn_name} must enforce Sec-Fetch-Site, tenant pin, bearer auth, and Cache-Control: no-store"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if (ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r146/scheduler.rs"))
        && prod.contains("fn spawn_background_workers")
        && !prod.contains("run_staggered_entity_agent_sweeps")
    {
        findings.push(make_finding(
            "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001",
            Severity::High,
            "scheduler::spawn_background_workers must schedule run_staggered_entity_agent_sweeps across all enclaves",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_round146(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.contains("r146/host_ops.rs"))
        && prod.contains("fn run_rtx3060_cutover")
        && !prod.contains("include_str!(\"../../../../infra/tuning/models.ini\")")
        && (!prod.contains("[qwen4-35b-a3b]")
            || !prod.contains("per_layer_token_embd=CPU")
            || !prod.contains("lazy-mode = on")
            || !prod.contains("llama_supports_qwen4exp"))
    {
        findings.push(make_finding(
            "SRV-QWEN4-ENGRAM-MMAP-AND-CUTOVER-001",
            Severity::High,
            "host_ops.rs must define [qwen4-35b-a3b] with lazy-mode = on, per_layer_token_embd=CPU, and llama_supports_qwen4exp source check",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
