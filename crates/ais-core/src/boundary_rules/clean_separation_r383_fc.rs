use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const RETIRED_GEMINI_TOKENS: &[&str] = &[
    "gemini-1.5-",
    "gemini-2.0-",
    "gemini-2.5-",
    "gemini-3.8-",
    "gemini-3.6-",
    "gemini-3.5-",
    "gemini-3-",
    "gemini-4-argon",
    "gemini-pro",
];

fn contains_retired_gemini(raw: &str) -> bool {
    RETIRED_GEMINI_TOKENS.iter().any(|tok| raw.contains(tok))
}

fn check_no_retired_gemini_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let n = ctx.norm.as_str();
    let is_target = n.ends_with("infra/gcp/cloudbuild/cloudbuild.yaml")
        || n.ends_with("apps/service/meet/functions/transcribe/main.py")
        || n.ends_with("apps/product/app/src/routes/agent/preferences.rs")
        || n.ends_with("apps/product/app/src/routes/agent/chat/drafts.rs")
        || n.ends_with("apps/product/app/static/js/agent-widget.js")
        || n.ends_with("apps/product/engine/src/flows/executor/nodes/core/impls.rs")
        || n.contains("r383_fc/retired_gemini");
    if !is_target {
        return;
    }
    let body = ctx
        .rust_prod
        .as_deref()
        .or(ctx.js_prod.as_deref())
        .unwrap_or(ctx.raw);
    if contains_retired_gemini(body) {
        findings.push(make_finding(
            "AI-NO-RETIRED-GEMINI-MODELS-GLOBAL-R383-001",
            Severity::High,
            "Production AI configs/routes must use gemini-4-carbon (Plan) and gemini-helium (Act), never retired gemini-1.5/2.0/2.5/3.*/pro/argon",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_gemini_wire_and_perf_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let n = ctx.norm.as_str();
    if (n.ends_with("crates/adapters/ai/src/gemini/types.rs")
        || n.contains("r383_fc/gemini_types.rs"))
        && prod.contains("pub enum GeminiPart")
        && (!prod.contains("thoughtSignature") || !prod.contains("system_instruction"))
    {
        findings.push(make_finding(
            "AI-GEMINI-THOUGHT-SIGNATURE-AND-ZERO-RAW-BODY-LOG-R383-003",
            Severity::Critical,
            "GeminiRequest/GeminiPart must include systemInstruction and thoughtSignature round-tripping for Gemini 4 multi-turn tool calls",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("crates/adapters/ai/src/gemini/impls.rs")
        || n.contains("r383_fc/gemini_impls.rs"))
        && prod.contains("fn handle_gemini_error")
        && (prod.contains("request_body_text") || prod.contains("max_output_tokens: 1024"))
    {
        findings.push(make_finding(
            "AI-GEMINI-THOUGHT-SIGNATURE-AND-ZERO-RAW-BODY-LOG-R383-003",
            Severity::High,
            "GeminiService must serialize once (no raw request_body_text error logging) and budget max_output_tokens >= 8192 for Gemini 4 thinking",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("apps/product/app/src/services/security_events/mod.rs")
        || n.contains("r383_fc/security_events_mod.rs"))
        && prod.contains("pub struct SecurityEventService")
        && !prod.contains("LruCache")
    {
        findings.push(make_finding(
            "PERF-SHARDED-SECURITY-EVENTS-AND-UNIFIED-ACCESS-SHARDS-R383-005",
            Severity::High,
            "SecurityEventService must use 16-stripe StdMutex<LruCache> instead of global async RwLock<HashMap> sort cliffs",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("apps/product/app/src/services/security_events/handlers.rs")
        || n.contains("r383_fc/security_events_handlers.rs"))
        && prod.contains("sort_unstable_by_key")
    {
        findings.push(make_finding(
            "PERF-SHARDED-SECURITY-EVENTS-AND-UNIFIED-ACCESS-SHARDS-R383-005",
            Severity::High,
            "SecurityEventService handlers must evict in O(1) via sharded LRU without sort_unstable_by_key under lock",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("apps/product/app/src/middleware/audit_logger/filters.rs")
        || n.contains("r383_fc/filters.rs"))
        && prod.contains("pub struct AccessTracker")
        && !prod.contains("UserAnomalyState")
    {
        findings.push(make_finding(
            "PERF-SHARDED-SECURITY-EVENTS-AND-UNIFIED-ACCESS-SHARDS-R383-005",
            Severity::High,
            "AccessTracker must unify accesses, ips, and resource_types inside 16-stripe UserAnomalyState (1 lock per request)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_wave159_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let n = ctx.norm.as_str();
    if (n.ends_with("agent-loop/src/external_models.rs") || n.contains("w159/external_models.rs"))
        && prod.contains("struct FrontierModelRegistry")
        && (!prod.contains("service_tier") || !prod.contains("frontier_models.json"))
    {
        findings.push(make_finding(
            "AI-PLAN-CARBON-HIGH-ACT-HELIUM-AND-FRONTIER-CANARY-W159-002",
            Severity::Critical,
            "FrontierModelRegistry must enforce Paid-Tier (service_tier != free) canary gate and atomic frontier_models.json persistence",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("agent-loop/src/autocode.rs") || n.contains("w159/autocode.rs"))
        && !extract_all_rust_fn_spans(prod, None, "should_run_playwright_ui_audit")
            .iter()
            .all(|b| {
                (b.contains("core_app_prefix") || b.contains("apps/product/app/"))
                    && !b.contains("if changed_files.is_empty() {\n        return true;")
            })
    {
        findings.push(make_finding(
            "AGT-UNIVERSAL-FLEET-SUPERVISOR-AND-COMPILE-LOCK-SCOPE-W159-004",
            Severity::High,
            "autocode.rs should_run_playwright_ui_audit must scope strictly to apps/product/app/ and return false for empty changed_files",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("agent-service/src/lib.rs") || n.contains("w159/agent_service_lib.rs"))
        && prod.contains("pub async fn run_server")
        && !prod.contains("FleetWatchdogRegistry")
    {
        findings.push(make_finding(
            "AGT-UNIVERSAL-FLEET-SUPERVISOR-AND-COMPILE-LOCK-SCOPE-W159-004",
            Severity::High,
            "agent-service run_server must wire FleetWatchdogRegistry with live JoinSet reaping into /health and /v1/agents/fleet-health",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (n.ends_with("agent-loop/src/converge.rs") || n.contains("w159/converge.rs"))
        && prod.contains("pub fn cmd_supervise")
        && (!prod.contains("load_shedding") || !prod.contains("ActiveState"))
    {
        findings.push(make_finding(
            "AGT-UNIVERSAL-FLEET-SUPERVISOR-AND-COMPILE-LOCK-SCOPE-W159-004",
            Severity::High,
            "converge.rs cmd_supervise must inspect ActiveState (active|activating) and honor /run/shigaki-srv/load_shedding",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_round383_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("crates/ais-core/")
    {
        return;
    }
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if is_fc {
        check_no_retired_gemini_fc(ctx, findings);
        check_gemini_wire_and_perf_fc(ctx, findings);
    }
    if is_ag {
        check_wave159_agents(ctx, findings);
    }
}
