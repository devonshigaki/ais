use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w150_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let srv_or_core =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if agt_or_core {
        if ctx.norm.ends_with("crates/agent-loop/src/gemini.rs")
            || ctx.norm.ends_with("crates/agent-loop/src/openai.rs")
            || ctx.norm.ends_with("crates/agent-loop/src/anthropic.rs")
        {
            emit(
                ctx,
                findings,
                "AGENT-PROVIDER-AGNOSTIC-EXTERNAL-MODELS-W150-001",
                Severity::High,
                "Use provider-agnostic external_models.rs instead of vendor-named model files",
            );
        }
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w150_agents_rust(ctx, prod, findings);
        }
    }
    if srv_or_core {
        check_w150_srv(ctx, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w150_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.contains("w150/external_models.rs")
    {
        if prod.contains("qwen4-35b-a3b-262k") {
            emit(
                ctx,
                findings,
                "AGENT-32G-BURST-RAM-ROOFLINE-AND-128K-ID-W150-005",
                Severity::High,
                "external_models.rs must reference qwen4-35b-a3b-128k (matching models.ini), never -262k",
            );
        }
        for span in extract_all_rust_fn_spans(prod, None, "allows_large_31g_burst_preset_with_nvme")
        {
            if span.contains("|| nvme_fast_tier") {
                emit(
                    ctx,
                    findings,
                    "AGENT-32G-BURST-RAM-ROOFLINE-AND-128K-ID-W150-005",
                    Severity::High,
                    "32 GiB hosts must not auto-load 31 GiB Qwen4-35B-A3B merely because NVMe is mounted",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w150/autocode.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_tool_loop") {
            if !span.contains("last_fast_check") || !span.contains("COMPILE_SEMAPHORE") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-FRONTIER-FAST-CHECK-MEMO-AND-SEMAPHORE-W150-003",
                    Severity::High,
                    "run_tool_loop must serialize and diff-memoize run_fast_check via COMPILE_SEMAPHORE + last_fast_check",
                );
            }
            if !span.contains("nudged_zero_edit_completion") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-ZERO-EDIT-CONTINUATION-AND-SFT-FALLBACK-W150-004",
                    Severity::High,
                    "run_tool_loop must preserve warm prompt cache with zero-edit continuation nudge",
                );
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "run_carbon_plan") {
            if !span.contains("resolve_plan_model") || span.contains(",\n        true,") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-CARBON-PLAN-HELIUM-ACT-SEPARATION-W150-002",
                    Severity::Critical,
                    "run_carbon_plan must stay read-only (allow_write=false) on resolve_plan_model()",
                );
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/lib.rs") || ctx.norm.contains("w150/agent_mcp.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "check_tool_access") {
            if !span.contains("is_tool_killswitched") {
                emit(
                    ctx,
                    findings,
                    "MCP-RUNTIME-KILLSWITCH-ENFORCED-W150-006",
                    Severity::High,
                    "agent-mcp check_tool_access must enforce AGENT_DISABLED_MCP_TOOLS kill-switch",
                );
            }
        }
    }
}

fn check_w150_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/hardware/stock_specs.json")
        || ctx.norm.contains("w150/stock_specs.json"))
        && (ctx.raw.contains("ST3000DM001")
            || ctx.raw.contains("GTX 670")
            || !ctx.raw.contains("\"schema_version\": \"2.0.0\""))
    {
        emit(
            ctx,
            findings,
            "SRV-HW-MANIFEST-V2-NO-RETIRED-SILICON-W150-010",
            Severity::High,
            "stock_specs.json must be schema_version 2.0.0 with zero retired ST3000DM001 or GTX 670 entries",
        );
    }
    if ctx.norm.ends_with("ais.yaml") && ctx.raw.contains("gemini-2.5-") {
        emit(
            ctx,
            findings,
            "SRV-HW-MANIFEST-V2-NO-RETIRED-SILICON-W150-010",
            Severity::Medium,
            "ais.yaml must not pin retired gemini-2.5-* models",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs") || ctx.norm.contains("w150/psi.rs"))
        && prod.contains("fn run_psi_shedder")
        && !prod.contains("select_autocode_cpu_quota")
    {
        emit(
            ctx,
            findings,
            "SRV-DYNAMIC-PSI-AUTOCODE-QUOTA-STEPPING-W150-008",
            Severity::High,
            "psi.rs::run_psi_shedder must dynamically step autocode.slice CPUQuota via select_autocode_cpu_quota",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/mod.rs")
        || ctx.norm.contains("w150/ops_mod.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "verify_deploy_repo_provenance") {
            if !span.contains("safe.directory=") {
                emit(
                    ctx,
                    findings,
                    "SRV-ROOT-GIT-SAFE-DIRECTORY-PROVENANCE-W150-009",
                    Severity::High,
                    "verify_deploy_repo_provenance must pass -c safe.directory=<repo> for root-invoked deploys",
                );
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.contains("w150/beta_deploy.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "deploy_cargo_target_dir") {
            if !span.contains("/srv/nvme_vault/cargo_target") {
                emit(
                    ctx,
                    findings,
                    "SRV-NVME-9100-CARGO-TARGET-AND-LLD-SSOT-W150-007",
                    Severity::High,
                    "deploy_cargo_target_dir must prefer CPU-direct NVMe /srv/nvme_vault/cargo_target",
                );
            }
        }
    }
}
