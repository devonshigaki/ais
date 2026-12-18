use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w64_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if ctx.norm.ends_with(".githooks/pre-commit") || ctx.norm.ends_with("/w64/pre-commit") {
            if !ctx.raw.contains("lake build") {
                emit_w64(
                    ctx,
                    findings,
                    "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001",
                    Severity::Medium,
                    "agents/.githooks/pre-commit must run `lake build` for formal Check.lean verification",
                );
            }
            return;
        }
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w64_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w64/models.ini") {
        if ctx.raw.contains("sleep-idle-seconds = 90") {
            emit_w64(
                ctx,
                findings,
                "SRV-BURST-NO-SLEEP-RELOAD-CRASH-AND-PRO-SSD-TARGET-001",
                Severity::High,
                "models.ini must set sleep-idle-seconds = -1 (prevent fit.cpp:572 wakeup GGML_ABORT) and unload via router /models/unload",
            );
        }
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_w64_srv_rust(ctx, prod, findings);
    }
}

fn emit_w64(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w64_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || ctx.norm.ends_with("/w64/agent_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "build_and_stage_agent_binary") {
            if !s.contains("CARGO_TARGET_DIR") {
                emit_w64(
                    ctx,
                    findings,
                    "SRV-BURST-NO-SLEEP-RELOAD-CRASH-AND-PRO-SSD-TARGET-001",
                    Severity::High,
                    "agent_deploy.rs must redirect CARGO_TARGET_DIR off root OS SSD to /mnt/pro_ssd/cargo_target",
                );
                return;
            }
        }
    }
}

fn check_w64_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/sandbox.rs")
        || ctx.norm.ends_with("/w64/sandbox.rs")
    {
        let has_loop = prod.contains("\"crates/agent-loop/\"")
            || prod.contains("\"crates/agent-loop/src/autocode.rs\"");
        if !has_loop || !prod.contains("\"docs/formal_methods/\"") {
            emit_w64(
                ctx,
                findings,
                "AGT-AUTOCODE-SELF-MOD-AND-EVALUATOR-JAIL-001",
                Severity::Critical,
                "FORBIDDEN_EDIT_PREFIXES in sandbox.rs must lock autocode.rs, sandbox.rs, docs/formal_methods/, and autoresearch evaluators",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.ends_with("/w64/sensors.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "evaluate_codebase_inactivity") {
            if !s.contains("--no-optional-locks") || s.contains("\".git/index\"") {
                emit_w64(
                    ctx,
                    findings,
                    "AGT-NO-GIT-INDEX-SELF-POISON-AND-PTY-QUIESCENCE-001",
                    Severity::High,
                    "evaluate_codebase_inactivity must use git --no-optional-locks and must not stat .git/index (prevents stat-cache self-starvation)",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/main.rs") || ctx.norm.ends_with("/w64/main.rs") {
        if prod.contains("sub_cfg.task = \"Review the backlog") {
            emit_w64(
                ctx,
                findings,
                "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001",
                Severity::High,
                "agent-loop main.rs must not inject non-empty fallback prompt over --portfolio --from-ais-backlog",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w64/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if s.contains("if attempt == 2") {
                emit_w64(
                    ctx,
                    findings,
                    "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001",
                    Severity::High,
                    "run_autocode_cycle must not prematurely abort on attempt == 2 inside 0..=4 waterfall",
                );
                return;
            }
            if !s.contains("detect_active_server_pty_or_git_session") {
                emit_w64(
                    ctx,
                    findings,
                    "AGT-NO-GIT-INDEX-SELF-POISON-AND-PTY-QUIESCENCE-001",
                    Severity::High,
                    "run_autocode_cycle must check active PTY/git transport quiescence before consuming GPU",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_local_tool_loop_inner") {
            if !s.contains("release_gpu_slot") {
                emit_w64(
                    ctx,
                    findings,
                    "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001",
                    Severity::High,
                    "run_local_tool_loop_inner must release GPU slot across CPU run_fast_check compilation",
                );
                return;
            }
        }
    }
}
