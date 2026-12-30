use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w142_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let srv_or_core =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);

    if srv_or_core && ctx.norm.ends_with("infra/k8s/04-satellites.yaml") {
        let has_2gi = ctx.raw.contains("name: freshcredit-crm") && ctx.raw.contains("memory: 2Gi");
        if has_2gi {
            emit(
                ctx,
                findings,
                "SRV-CRM-3GI-AND-ROUTER-126-W142-005",
                Severity::High,
                "04-satellites.yaml must allocate memory: 3Gi for freshcredit-crm & freshcredit-crm-worker to eliminate cgroup memory.max stalls",
            );
        }
    }

    if srv_or_core && ctx.norm.ends_with("infra/cloudflare/failover-worker.js") {
        if let Some(span) = ctx.js_prod.as_deref() {
            for win in super::extract_all_js_fn_spans(span, "routeStatefulOrFence") {
                if !win.contains("request.bodyUsed") {
                    emit(
                        ctx,
                        findings,
                        "SRV-CRM-3GI-AND-ROUTER-126-W142-005",
                        Severity::High,
                        "failover-worker.js::routeStatefulOrFence must guard request.bodyUsed before forwarding non-idempotent POST to standby",
                    );
                }
            }
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.norm.ends_with("crates/ais-core/src/router.rs")
        && prod.contains("fn route_model")
        && prod.contains("\"gemini-4-hydrogen\"")
    {
        emit(
            ctx,
            findings,
            "AIS-CARBON-ONLY-ROUTER-W142-004",
            Severity::High,
            "ais-core router.rs must route all tiers to gemini-4-carbon (gemini-4-hydrogen retired)",
        );
    }

    if agt_or_core
        && ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        && prod.contains("struct HeavyInferenceLease")
        && (!prod.contains("vram_lock") || !prod.contains("StickyBurstGuard"))
    {
        emit(
            ctx,
            findings,
            "AGT-VRAM-RWLOCK-AND-STICKY-STREAM-W142-002",
            Severity::Critical,
            "HeavyInferenceLease must enforce RwLock mutual exclusion (vram_lock) and StickyBurstGuard across streaming/non-streaming :8090/:8094 turns",
        );
    }

    if agt_or_core
        && ctx.norm.ends_with("crates/agent-service/src/ai_gateway.rs")
        && prod.contains("fn run_streaming_ai_chat")
        && (!prod.contains("is_allowed_external_client_tool")
            || !prod.contains("allowed_client_tools"))
    {
        emit(
            ctx,
            findings,
            "AGT-GATEWAY-CLIENT-TOOL-ALLOWLIST-W142-001",
            Severity::Critical,
            "ai_gateway.rs::run_streaming_ai_chat must enforce strict allowed_client_tools allowlist so unloaded CRM tools never trigger dynamic-tool crashes in Twenty",
        );
    }

    if agt_or_core && ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs") {
        for span in
            super::extract_all_rust_fn_spans(prod, None, "run_deep_person_company_dossier_pass")
        {
            if span.contains("true,") && span.contains("chat_json_schema_for") {
                let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("GovernorRole::Lead,true,") {
                    emit(
                        ctx,
                        findings,
                        "AGT-DOSSIER-RESIDENT-AND-AUTOCODE-SPIN-GUARD-W142-003",
                        Severity::High,
                        "lead_single.rs::run_deep_person_company_dossier_pass must run on resident :8090 (use_burst=false) to avoid 60s NVMe reload ping-pong",
                    );
                }
            }
        }
    }

    if agt_or_core && ctx.norm.ends_with("crates/agent-loop/src/autocode.rs") {
        for span in super::extract_all_rust_fn_spans(prod, None, "run_tool_loop") {
            if !span.contains("consecutive_unmutated_turns") {
                emit(
                    ctx,
                    findings,
                    "AGT-DOSSIER-RESIDENT-AND-AUTOCODE-SPIN-GUARD-W142-003",
                    Severity::High,
                    "autocode.rs::run_tool_loop must enforce a mutation-free consecutive_unmutated_turns spin circuit breaker",
                );
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
