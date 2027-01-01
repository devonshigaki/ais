use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w68_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w68_srv_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w68_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w68_agents_rust(ctx, prod, findings);
        }
    }
}

fn emit_w68(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w68_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("sovereign-ai-steward.timer")
        || ctx.norm.ends_with("/w68/sovereign-ai-steward.timer"))
        && ctx.raw.contains("02:08:00")
    {
        emit_w68(
            ctx,
            findings,
            "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
            Severity::Medium,
            "sovereign-ai-steward.timer must run post-DR (e.g., 02:25:00 UTC) so daily steward does not sample mid-backup cold-HDD PSI",
        );
        return;
    }
    if (ctx.norm.ends_with("sovereign-autocode.service")
        || ctx.norm.ends_with("/w68/sovereign-autocode.service"))
        && (ctx.raw.contains("TimeoutStartSec=2700") || ctx.raw.contains("TimeoutStartSec=1800"))
    {
        emit_w68(
            ctx,
            findings,
            "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
            Severity::Medium,
            "sovereign-autocode.service must set TimeoutStartSec>=3600 so final V_after + audit after Attempt 2 are never SIGTERM'd",
        );
    }
}

fn check_w68_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || ctx.norm.ends_with("/w68/steward.rs")
    {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "query_gpu_ai_on_with_priority")
        {
            if !s.contains("unload_burst_router_model") && !s.contains("/models/unload") {
                emit_w68(
                    ctx,
                    findings,
                    "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
                    Severity::High,
                    "steward.rs query_gpu_ai_on_with_priority must unload :8094 burst models after completion",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || ctx.norm.ends_with("/w68/ai_gsd.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_ask") {
            if s.contains("BURST_LLAMA_URL") && !s.contains("/models/unload") {
                emit_w68(
                    ctx,
                    findings,
                    "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
                    Severity::High,
                    "ai_gsd.rs run_ask must unload :8094 burst models after completion",
                );
                return;
            }
        }
    }
}

fn check_w68_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w68/gemini.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "chat_multimodal_vision") {
            if !s.contains("unload_burst_model") {
                emit_w68(
                    ctx,
                    findings,
                    "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
                    Severity::High,
                    "gemini.rs chat_multimodal_vision must unload :8094 burst vision model after completion",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w68/inference.rs")
    {
        for fn_name in ["chat_json_schema_for", "chat_raw_openai_for"] {
            for s in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !s.contains("unload_burst_model_at") {
                    emit_w68(
                        ctx,
                        findings,
                        "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001",
                        Severity::High,
                        "HeavyInferenceLease burst callers must invoke unload_burst_model_at after burst completion",
                    );
                    return;
                }
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/research.rs")
        || ctx.norm.ends_with("/w68/research.rs")
    {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_entity_research_sweep")
        {
            if s.contains("let ev = sha256_hex(summary.as_bytes())") {
                emit_w68(
                    ctx,
                    findings,
                    "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001",
                    Severity::High,
                    "run_entity_research_sweep must hash stable quantized/ID evidence rather than volatile global counter prose",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w68/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if s.contains(
                "if stall.current_tier() == ModelEscalationTier::LocalGpu && !local_burst_escalated",
            ) {
                emit_w68(
                    ctx,
                    findings,
                    "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001",
                    Severity::High,
                    "autocode.rs zero-edit and parity branches must gate local_burst_escalated on !can_escalate_away",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "generate_morning_report") {
            if !s.contains("shigaki_sla.prom") {
                emit_w68(
                    ctx,
                    findings,
                    "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001",
                    Severity::Medium,
                    "generate_morning_report must fall back to shigaki_sla.prom when SOVEREIGN_SLA_REPORT_PATH is unset",
                );
                return;
            }
        }
    }
}
