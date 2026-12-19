use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w75_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx.norm.ends_with("infra/k8s/03-databases.yaml")
            || ctx.norm.ends_with("/w75/03-databases.yaml"))
    {
        for line in ctx.raw.lines() {
            if line.contains("redis-server")
                && line.contains("--appendonly yes")
                && !line.contains("--appendfsync no")
            {
                emit_w75(
                    ctx,
                    findings,
                    "TWENTY-DASHBOARD-HASH-STABILITY-AND-REDIS-AOF-001",
                    Severity::High,
                    "03-databases.yaml satellite-redis must set --appendfsync no --aof-rewrite-incremental-fsync yes to prevent BullMQ fsync IO storms",
                );
                return;
            }
        }
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w75_finops_separation(ctx, prod, findings);
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w75_agents(ctx, prod, findings);
    }
}

fn emit_w75(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w75_finops_separation(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/finops.rs")
        || ctx.norm.ends_with("/w75/srv_finops.rs"))
        && prod.contains("struct ServerFinOpsReport")
    {
        for forbidden in [
            "list_cost_usd",
            "credits_remaining_usd",
            "pass_rate_with_ais",
        ] {
            if prod.contains(forbidden) {
                emit_w75(
                    ctx,
                    findings,
                    "FINOPS-THREE-LEDGER-STRICT-SEPARATION-001",
                    Severity::Critical,
                    "ServerFinOpsReport must never commingle agent token/credit or AIS lift metrics",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-core/src/finops.rs")
        || ctx.norm.ends_with("/w75/agent_finops.rs"))
        && prod.contains("struct AgentEconomicsReport")
    {
        for forbidden in [
            "live_ups_watts",
            "daily_capex_amort_usd",
            "pass_rate_with_ais",
        ] {
            if prod.contains(forbidden) {
                emit_w75(
                    ctx,
                    findings,
                    "FINOPS-THREE-LEDGER-STRICT-SEPARATION-001",
                    Severity::Critical,
                    "AgentEconomicsReport must never commingle bare-metal server power/CapEx or AIS lift metrics",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/ais-core/src/attribution.rs")
        || ctx.norm.ends_with("/w75/attribution.rs"))
        && prod.contains("struct AisAttributionReport")
    {
        for forbidden in ["live_ups_watts", "credits_remaining_usd", "daily_power_usd"] {
            if prod.contains(forbidden) {
                emit_w75(
                    ctx,
                    findings,
                    "FINOPS-THREE-LEDGER-STRICT-SEPARATION-001",
                    Severity::Critical,
                    "AisAttributionReport must never commingle server infrastructure power or agent cloud credit balances",
                );
                return;
            }
        }
    }
}

fn check_w75_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w75/inference.rs"))
        && prod.contains("enum SovereignInferenceMode")
    {
        if !prod.contains("FrontierDirect")
            || !prod.contains("Cascading")
            || !prod.contains("sanitize_external_llm_prompt")
        {
            emit_w75(
                ctx,
                findings,
                "INFERENCE-MODE-REVERSIBLE-SWITCH-AND-EGRESS-SANITIZE-001",
                Severity::Critical,
                "SovereignInferenceMode must remain reversible (Cascading <-> FrontierDirect) and sanitize all external credit payloads",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-harness/src/lib.rs")
        || ctx.norm.ends_with("/w75/harness.rs"))
        && prod.contains("struct StallDetector")
        && !prod.contains("record_state_turn")
    {
        emit_w75(
            ctx,
            findings,
            "FRONTIER-CIRCUIT-BREAKER-AND-OSC-GUARD-001",
            Severity::High,
            "StallDetector must expose record_state_turn for period-k A->B->A semantic oscillation termination",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w75/autocode.rs"))
        && prod.contains("fn run_tool_loop")
        && (!prod.contains("check_task_budget") || !prod.contains("resolve_with_env_override"))
    {
        emit_w75(
            ctx,
            findings,
            "FRONTIER-CIRCUIT-BREAKER-AND-OSC-GUARD-001",
            Severity::Critical,
            "autocode.rs must enforce check_task_budget before every external turn and support resolve_with_env_override",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w75/scheduler.rs"))
        && prod.contains("fn semantic_dashboard_snapshot_sha256")
    {
        let stable_hash =
            extract_all_rust_fn_spans(prod, None, "semantic_dashboard_snapshot_sha256")
                .iter()
                .any(|s| s.contains("- Resources ("));
        if !stable_hash {
            emit_w75(
                ctx,
                findings,
                "TWENTY-DASHBOARD-HASH-STABILITY-AND-REDIS-AOF-001",
                Severity::High,
                "scheduler.rs semantic_dashboard_snapshot_sha256 must strip '- Resources (' lines to prevent Postgres dashboard churn",
            );
        }
    }
}
