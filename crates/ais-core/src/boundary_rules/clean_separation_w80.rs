use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w80_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w80_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w80_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w80_agents(ctx, prod, findings);
    }
}

fn check_w80_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w80/models.ini") {
        if !ctx.raw.contains("cache-ram = 1024") || !ctx.raw.contains("cache-reuse = 256") {
            emit_w80(
                ctx,
                findings,
                "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001",
                Severity::High,
                "models.ini [*] must bound cache-ram = 1024 and enable cache-reuse = 256 inside burstllm.slice",
            );
            return;
        }
        if let Some((_, rest)) = ctx.raw.split_once("[qwen36-35b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("c = 65536") {
                emit_w80(
                    ctx,
                    findings,
                    "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001",
                    Severity::High,
                    "models.ini [qwen36-35b-a3b] must allocate 64K hybrid DeltaNet context (c = 65536)",
                );
                return;
            }
        }
        if let Some((_, rest)) = ctx.raw.split_once("[qwen4-35b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("override-tensor = per_layer_token_embd=CPU")
                || !sec.contains("Qwen4-35B-A3B-UD-IQ4_XS-00001-of-00002.gguf")
            {
                emit_w80(
                    ctx,
                    findings,
                    "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001",
                    Severity::High,
                    "models.ini [qwen4-35b-a3b] must use -00001-of-00002.gguf and override-tensor = per_layer_token_embd=CPU",
                );
            }
        }
        return;
    }

    if ctx.norm.ends_with(".sh")
        && (ctx.raw.contains("docker volume prune")
            || ctx.raw.contains("docker volume rm")
            || (ctx.raw.contains("docker system prune") && ctx.raw.contains("--volumes")))
    {
        emit_w80(
            ctx,
            findings,
            "SRV-NO-DOCKER-VOLUME-PRUNE-K3S-HOSTPATH-001",
            Severity::Critical,
            "Never invoke docker volume prune/rm/--volumes: K3s 01-storage.yaml hostPath PVs live in /var/lib/docker/volumes/*/_data",
        );
    }
}

fn check_w80_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("\"volume\", \"prune\"")
        || prod.contains("\"volume\", \"rm\"")
        || (prod.contains("\"system\"")
            && prod.contains("\"prune\"")
            && prod.contains("\"--volumes\""))
        || prod.contains("docker volume prune")
        || prod.contains("docker volume rm")
    {
        emit_w80(
            ctx,
            findings,
            "SRV-NO-DOCKER-VOLUME-PRUNE-K3S-HOSTPATH-001",
            Severity::Critical,
            "shigaki-srv must never invoke docker volume prune/rm/--volumes over K3s hostPath volumes",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w80/host_ops.rs"))
        && prod.contains("MODELS_RTX3060_INI")
        && !prod.contains("include_str!(\"../../../../infra/tuning/models.ini\")")
        && (!prod.contains("cache-ram = 1024")
            || !prod.contains("cache-reuse = 256")
            || !prod.contains("\"\\\"qwen4\\\"\""))
    {
        emit_w80(
            ctx,
            findings,
            "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001",
            Severity::High,
            "host_ops.rs MODELS_RTX3060_INI must bound cache-ram = 1024 / cache-reuse = 256 and llama_supports_qwen4exp must verify llama-vocab.cpp \"qwen4\"",
        );
    }
}

fn check_w80_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ((ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w80/gemini.rs"))
        && prod.contains("fn probe_ctx_limit")
        && (!prod.contains("extract_ctx_limit_from_models_json")
            || !prod.contains("probe_ctx_limit_for_model"))
    {
        emit_w80(
            ctx,
            findings,
            "AGENT-ROUTER-PROBE-CTX-MODEL-AWARE-001",
            Severity::High,
            "gemini.rs probe_ctx_limit must resolve target model args/props via probe_ctx_limit_for_model instead of blind arr.first() fallback",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w80/autocode.rs"))
        && prod.contains("fn run_local_tool_loop_inner")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_local_tool_loop_inner") {
            if span.contains("probe_ctx_limit(") {
                emit_w80(
                    ctx,
                    findings,
                    "AGENT-ROUTER-PROBE-CTX-MODEL-AWARE-001",
                    Severity::High,
                    "autocode.rs run_local_tool_loop_inner must call probe_ctx_limit_for_model(use_burst, model_override)",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.ends_with("/w80/research_gov.rs"))
        && prod.contains("fn fetch_treasury_fiscal")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_treasury_fiscal") {
            if !span.contains("is_connect()") || !span.contains("is_request()") {
                emit_w80(
                    ctx,
                    findings,
                    "AGENT-TREASURY-FISCAL-TRANSIENT-RETRY-001",
                    Severity::Medium,
                    "research_gov.rs fetch_treasury_fiscal must perform bounded retry on transient is_connect()/is_request() TLS resets",
                );
                return;
            }
        }
    }
}

fn emit_w80(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
