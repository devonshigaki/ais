use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w52_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    if is_srv
        && (ctx.norm.ends_with("sovereign-systemone.service")
            || ctx.norm.ends_with("/w52/sovereign-systemone.service"))
    {
        if ctx.raw.contains("-t 4")
            || (ctx.raw.contains("llama-server")
                && !ctx.raw.contains("llama-server-vulkan")
                && !ctx.raw.contains("llama-server-cuda")
                && !ctx.raw.contains("-np 4"))
        {
            findings.push(make_finding(
                "SRV-SYSTEMONE-SLOTS-AND-OMP-BOUND-001",
                Severity::High,
                "sovereign-systemone.service must keep -np 4 with -t 2 inside aiops.slice AllowedCPUs=3,7",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if is_agents
        && (ctx
            .norm
            .ends_with("docs/formal_methods/AgentHarnessLoopGraph.lean")
            || ctx.norm.ends_with("/w52/AgentHarnessLoopGraph.lean"))
    {
        if !ctx.raw.contains("macBookPeer") || ctx.raw.contains("sorryAx") {
            findings.push(make_finding(
                "LEAN-RUST-ENUM-COUPLING-001",
                Severity::High,
                "AgentHarnessLoopGraph.lean must model macBookPeer waterfall tier with zero sorry",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/ais-core/src/pallets.rs") || ctx.norm.ends_with("/w52/pallets.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "active_pallets") {
            if !s.contains("is_compiled_in") && !s.contains("cfg!(feature") {
                findings.push(make_finding(
                    "AIS-FEATURE-CFG-ISOLATION-001",
                    Severity::Critical,
                    "active_pallets must gate every env/manifest pallet via is_compiled_in()",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/ais-cli/src/main.rs")
        || ctx.norm.ends_with("/w52/ais_cli_main.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            if prod.contains("fn run_converge_signals_inner") {
                "run_converge_signals_inner"
            } else {
                "run_converge_signals"
            },
        ) {
            if s.contains("OpenOptions::new()") || !s.contains("lean_has_active_sorry") {
                findings.push(make_finding("AIS-CONVERGE-DEDUP-IDEMPOTENT-001", Severity::High, "run_converge_signals must deduplicate atomically and strip Lean comments via lean_has_active_sorry", ctx.file.to_path_buf(), 1));
                break;
            }
        }
    }
    if is_agents
        && ((ctx.norm.ends_with("agent-loop/src/external_models.rs")
            || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
            || ctx.norm.ends_with("/w52/gemini.rs"))
    {
        for s in extract_all_rust_fn_spans(prod, None, "classify_task_complexity") {
            if s.contains("\"options\"") || !s.contains("\"questions\"") {
                findings.push(make_finding("SRV-SYSTEMONE-SLOTS-AND-OMP-BOUND-001", Severity::High, "classify_task_complexity must use /v1/systemone questions schema and non-350ms http timeout", ctx.file.to_path_buf(), 1));
                break;
            }
        }
    }
    if is_agents
        && (ctx.norm.ends_with("agent-loop/src/autocode.rs")
            || ctx.norm.ends_with("/w52/autocode.rs"))
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            let r_pos = s.find("resolve_task_from_ais_backlog");
            let m_pos = s.find("measure_parity_and_capture");
            if r_pos.zip(m_pos).is_some_and(|(r, m)| r > m) {
                findings.push(make_finding("AI-AUTOCODE-SCOPED-V0-AND-PORTFOLIO-001", Severity::High, "run_autocode_cycle must resolve AIS backlog before baseline_v0 measure_parity_and_capture", ctx.file.to_path_buf(), 1));
                break;
            }
        }
    }
}
