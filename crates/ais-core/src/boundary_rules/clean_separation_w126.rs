use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w126_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w126_agents(ctx, prod, findings);
    }
    if ctx.norm.ends_with("crates/ais-core/src/ontology.rs")
        && prod.contains("pub fn ensure_default_ontology_seeded(")
        && (!prod.contains("\"finops-gov\"")
            || !prod.contains("validate_builtin_ontology_freshness"))
    {
        emit(
            ctx,
            findings,
            "ONTOLOGY-DOMAIN-AND-ASSET-FRESHNESS-001",
            Severity::High,
            "ontology.rs must register finops-gov domain and expose validate_builtin_ontology_freshness",
        );
    }
}

fn check_w126_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        && prod.contains("async fn dispatch_cloud_credit_pools_")
        && (!prod.contains("CLOUD_HEDGE_STEP_MS")
            || !prod.contains("CLOUD_HEDGED_SKIPS_TOTAL")
            || extract_all_rust_fn_spans(prod, None, "try_frontier_direct_stream_for")
                .into_iter()
                .any(|s| !s.contains("tokio::time::timeout")))
    {
        emit(
            ctx,
            findings,
            "PERF-CLOUD-CREDIT-STAGGERED-HEDGE-001",
            Severity::High,
            "Multi-cloud credit pool dispatch must use staggered tail-at-scale hedging (timeout on &mut rx before HTTP POST) to prevent Nx token burn",
        );
    }
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        && prod.contains("CREATE TABLE IF NOT EXISTS gemini_spend")
        && (!prod.contains("idx_gemini_spend_ts_unix") || !prod.contains("idx_gemini_spend_run_id"))
    {
        emit(
            ctx,
            findings,
            "PERF-GEMINI-SPEND-INDEXED-001",
            Severity::High,
            "BudgetLedger gemini_spend must index ts_unix and run_id to avoid O(N) table scans on every LLM turn",
        );
    }
    if ctx.norm.ends_with("crates/agent-core/src/agent_store.rs")
        && prod.contains("pub struct AgentStore")
        && prod.contains("PRAGMA synchronous=FULL")
    {
        emit(
            ctx,
            findings,
            "AGT-AGENT-STORE-WAL-NORMAL-001",
            Severity::High,
            "Operational AgentStore WAL DBs must use PRAGMA synchronous=NORMAL",
        );
    }
    if ctx.norm.ends_with("crates/agent-core/src/finops.rs")
        && prod.contains("pub struct AgentEconomicsReport")
        && (!prod.contains("quarantined_tasks")
            || !prod.contains("agentic_turn_multiplier")
            || !prod.contains("prompt_cache_hit_ratio"))
    {
        emit(
            ctx,
            findings,
            "FINOPS-YIELD-QUALITY-COUNTERWEIGHT-001",
            Severity::High,
            "AgentEconomicsReport must track quarantined_tasks, agentic_turn_multiplier, and prompt_cache_hit_ratio counterweights",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
