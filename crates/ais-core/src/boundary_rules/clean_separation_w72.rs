use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w72_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w72_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        check_w72_agents(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        check_w72_freshcredit(ctx, findings);
    }
}

fn emit_w72(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w72_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/systemd/sovereign-sd.service")
        || ctx.norm.ends_with("/w72/sovereign-sd.service")
    {
        if ctx.raw.contains("--clip-on-cpu")
            || ctx.raw.contains("--diffusion-fa")
            || !ctx.raw.contains("--offload-to-cpu")
            || !ctx.raw.contains("--attn-type")
        {
            emit_w72(
                ctx,
                findings,
                "SRV-SD-FLUX-MODERN-FLAGS-001",
                Severity::High,
                "sovereign-sd.service must use --offload-to-cpu --attn-type (replacing deprecated --clip-on-cpu --diffusion-fa)",
            );
        }
        return;
    }
    if ctx.norm.ends_with("infra/k8s/02-network-policies.yaml")
        || ctx.norm.ends_with("/w72/02-network-policies.yaml")
    {
        if let Some(idx) = ctx.raw.find("name: protect-sovereign-agent") {
            let slice = &ctx.raw[idx..(idx + 1200).min(ctx.raw.len())];
            if !slice.contains("\"freshcredit-web\"") {
                emit_w72(
                    ctx,
                    findings,
                    "SRV-SD-FLUX-MODERN-FLAGS-001",
                    Severity::High,
                    "protect-sovereign-agent NetworkPolicy must admit freshcredit-web in freshcredit-com",
                );
            }
        }
    }
}

fn check_w72_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-service/src/ai_gateway.rs")
        || ctx.norm.ends_with("/w72/ai_gateway.rs")
    {
        if !prod.contains("GATEWAY_PROMPT_VERSION")
            || !prod.contains("apply_gateway_input_guard_and_mask")
            || !prod.contains("retrieve_hybrid_rag_context")
            || !prod.contains("record_gateway_trace")
            || prod.contains("local sovereign GPU (Vulkan)")
        {
            emit_w72(
                ctx,
                findings,
                "AGENT-GATEWAY-TOWER-INTEGRITY-001",
                Severity::High,
                "ai_gateway.rs must enforce input guard/PII mask, hybrid RAG, prompt versioning, waterfall trace recording, and accurate CUDA telemetry",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-core/src/verifier.rs")
        || ctx.norm.ends_with("/w72/verifier.rs"))
        && (!prod.contains("guard_and_mask_gateway_input")
            || !prod.contains("mask_gateway_pii")
            || !prod.contains("is_luhn_valid"))
    {
        emit_w72(
            ctx,
            findings,
            "AGENT-GATEWAY-TOWER-INTEGRITY-001",
            Severity::High,
            "verifier.rs must expose guard_and_mask_gateway_input, mask_gateway_pii, and Luhn validation",
        );
    }
}

fn check_w72_freshcredit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/adapters/ai/src/local.rs") || ctx.norm.ends_with("/w72/local.rs")
    {
        if prod.contains("\"gemma-3n-e2b\"")
            || !prod.contains("LOCAL_AI_API_KEY")
            || !prod.contains("bearer_auth")
        {
            emit_w72(
                ctx,
                findings,
                "FC-LOCAL-AI-BRIDGE-AUTH-001",
                Severity::High,
                "local.rs must use LOCAL_AI_API_KEY bearer_auth and retire gemma-3n-e2b default",
            );
        }
        return;
    }
    if (ctx
        .norm
        .ends_with("apps/product/app/src/routes/chatbot/ai.rs")
        || ctx.norm.ends_with("/w72/chatbot_ai.rs"))
        && (!prod.contains(".ai_service") || !prod.contains("AiMode::Cloud"))
    {
        emit_w72(
            ctx,
            findings,
            "FC-LOCAL-AI-BRIDGE-AUTH-001",
            Severity::High,
            "routes/chatbot/ai.rs must reuse state.ai_service and gate Gemini FinOps on AiMode::Cloud",
        );
    }
}
