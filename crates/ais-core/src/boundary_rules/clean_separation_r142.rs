use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round142_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || (ctx.norm.contains("xtask/") && !ctx.norm.ends_with("xtask/src/autoresearch.rs"))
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

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_fc {
        check_ai_sla_switcher_and_gemini4_r142(ctx, prod, findings);
    }
    if is_ag {
        check_ai_hybrid_escalation_r142(ctx, prod, findings);
    }
    if is_srv {
        check_srv_single_ampere_and_ups_r142(ctx, prod, findings);
    }
    if is_core {
        check_ais_living_backlog_r142(ctx, prod, findings);
    }
}

fn check_ai_sla_switcher_and_gemini4_r142(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001";
    if ctx.norm.ends_with("wiring_legacy/clients.rs") || ctx.norm.contains("r142/clients.rs") {
        let has_create = prod.contains("fn create_ai_service");
        if has_create && !prod.contains("SlaSwitchingAiService") {
            findings.push(make_finding(
                rule,
                Severity::High,
                "create_ai_service must wire SlaSwitchingAiService instead of single-provider bypass",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if (ctx.norm.ends_with("adapters/ai/src/gemini/impls.rs")
        || ctx.norm.ends_with("adapters/ai/src/gemini/types.rs")
        || ctx.norm.contains("r142/gemini_cfg.rs"))
        && (prod.contains("gemini-2.5-")
            || prod.contains("gemini-2.0-")
            || prod.contains("gemini-4-argon")
            || prod.contains("gemini-4-hydrogen"))
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "FreshCredit GeminiConfig must default to active gemini-helium (never retired gemini-2.5/2.0/argon/hydrogen)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ai_hybrid_escalation_r142(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001";
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.contains("r142/inference.rs") {
        let has_sla = prod.contains("enum LatencySla")
            && prod.contains("fn select_ai_route")
            && prod.contains("fn classify_inference_failure");
        let strict_safe = extract_all_rust_fn_spans(prod, None, "select_ai_route")
            .into_iter()
            .all(|b| {
                !b.split("LatencySla::LocalOnlyStrict")
                    .nth(1)
                    .and_then(|s| s.split("LatencySla::").next())
                    .is_some_and(|arm| {
                        arm.contains("ExternalFastApi") || arm.contains("ExternalDeepReasoningApi")
                    })
            });
        if !has_sla || !strict_safe {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "agent-core inference.rs must define LatencySla, select_ai_route (LocalOnlyStrict never external), and classify_inference_failure",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r142/autocode.rs") {
        let has_hybrid = prod.contains("rent_gpu_slot")
            && prod.contains("release_gpu_slot")
            && prod.contains("diagnose_failure_with_carbon");
        if !has_hybrid {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "agent-loop autocode.rs must enforce :8097 GPU slot rental/release and Carbon SystemFailure vs ModelFailure diagnosis",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if ((ctx.norm.ends_with("agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
        || ctx.norm.contains("r142/gemini.rs"))
        && prod.contains("struct LocalOpenAiClient")
        && !prod.contains("is_local_inference_url")
    {
        findings.push(make_finding(
            rule,
            Severity::Critical,
            "LocalOpenAiClient must verify is_local_inference_url before sending unsanitized prompts",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_single_ampere_and_ups_r142(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001";
    if ctx.norm.ends_with("shigaki-srv/src/gpu_governor.rs")
        || ctx.norm.contains("r142/gpu_governor.rs")
    {
        let allows_autocode = prod.contains("\"autocode\"");
        let guards_single = prod.contains("gpu_count == 1");
        if !allows_autocode || !guards_single {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "gpu_governor.rs must allow 'autocode' tenant role and map single-GPU thermal/capacity checks to GPU0",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if ctx.norm.ends_with("shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.contains("r142/host_ops.rs")
    {
        let has_ups_cap = prod.contains("\"-pl\", \"125\"")
            || (prod.contains("select_rtx3060_power_limit_watts") && prod.contains("\"125\""));
        let has_fa_quants = prod.contains("GGML_CUDA_FA_ALL_QUANTS=ON")
            && prod.contains("CMAKE_CUDA_ARCHITECTURES=86");
        if !has_ups_cap || !has_fa_quants {
            findings.push(make_finding(
                rule,
                Severity::High,
                "host_ops.rs must cap RTX 3060 at 125W (330W UPS safety) and compile CUDA sm_86 with GGML_CUDA_FA_ALL_QUANTS=ON",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if ctx.norm.ends_with("xtask/src/autoresearch.rs") || ctx.norm.contains("r142/xtask_ar.rs") {
        let hardcoded_gpu1 =
            prod.contains("[\"-i\", \"1\"") || prod.contains("\"-i\",\n            \"1\"");
        let lacks_cuda_8094 =
            prod.contains("bench_burst_vulkan") && !prod.contains("llama-server-cuda");
        if hardcoded_gpu1 || lacks_cuda_8094 {
            findings.push(make_finding(
                rule,
                Severity::High,
                "xtask autoresearch.rs must detect GPU count dynamically (not hardcoded -i 1) and accept llama-server-cuda on :8094",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ais_living_backlog_r142(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let rule = "AIS-LIVING-BACKLOG-SORTED-SCHEMA-001";
    if ctx.norm.ends_with("ais-cli/src/main.rs") || ctx.norm.contains("r142/ais_cli.rs") {
        let has_backlog = prod.contains("fn run_backlog")
            && prod.contains("\"items\"")
            && prod.contains("rice_score");
        if !has_backlog {
            findings.push(make_finding(
                rule,
                Severity::High,
                "ais-cli main.rs must implement Commands::Backlog sorted by (priority, -rice_score) with JSON 'items'",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
