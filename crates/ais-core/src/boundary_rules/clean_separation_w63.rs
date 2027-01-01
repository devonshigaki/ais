use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w63_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w63_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/tuning/models.ini")
        || ctx.norm.ends_with("/w63/models.ini")
        || ctx
            .norm
            .ends_with("infra/systemd/sovereign-autocode.service")
        || ctx.norm.ends_with("/w63/sovereign-autocode.service")
    {
        check_w63_srv_configs(ctx, findings);
    }
}

fn emit_w63(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w63_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("models.ini") {
        for hdr in [
            "[qwen25-coder-14b]",
            "[qwen3-coder-30b-a3b]",
            "[qwen36-35b-a3b]",
            "[qwen36-35b-a3b-262k]",
            "[qwen35-35b-a3b]",
        ] {
            if let Some((_, rest)) = ctx.raw.split_once(hdr) {
                let sec = rest.split("\n[").next().unwrap_or(rest);
                if !sec.contains("load-mode = mmap") {
                    emit_w63(
                        ctx,
                        findings,
                        "SRV-MODELS-MMAP-AND-AUTOCODE-LOCAL-FIRST-001",
                        Severity::High,
                        "models.ini >=14B preset must set load-mode = mmap so burstllm.slice pages cleanly",
                    );
                    return;
                }
            }
        }
        return;
    }
    if ctx.norm.ends_with("sovereign-autocode.service")
        && (ctx.raw.contains("--mode hybrid")
            || (!ctx.raw.contains("--mode local-first")
                && !ctx.raw.contains("--mode external-only")))
    {
        emit_w63(
            ctx,
            findings,
            "SRV-MODELS-MMAP-AND-AUTOCODE-LOCAL-FIRST-001",
            Severity::High,
            "sovereign-autocode.service must run --mode local-first or --mode external-only (never --mode hybrid)",
        );
    }
}

fn check_w63_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w63/gemini.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "resolve_burst_model") {
            if let Some((_, list_tail)) = s.split_once("for preferred in [") {
                let list_slice = list_tail.split(']').next().unwrap_or("");
                if list_slice.contains("\"qwen4-35b-a3b\"") {
                    emit_w63(
                        ctx,
                        findings,
                        "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
                        Severity::High,
                        "gemini.rs must not default-probe unguarded qwen4-35b-a3b preset",
                    );
                    return;
                }
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "chat_tools_with_json") {
            if s.contains(".clamp(256, 2048)") && !s.contains("8192") {
                emit_w63(
                    ctx,
                    findings,
                    "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
                    Severity::High,
                    "gemini.rs::chat_tools_with_json must allow >=8192 output tokens when n_ctx >= 16_384",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "is_macbook_online_fast") {
            if !s.contains("probe_macbook_gate_status") && !s.contains("IdleAttested") {
                emit_w63(
                    ctx,
                    findings,
                    "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
                    Severity::High,
                    "gemini.rs::is_macbook_online_fast must enforce MacBook HID/AC idle attestation",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-harness/src/lib.rs") || ctx.norm.ends_with("/w63/lib.rs"))
        && extract_all_rust_fn_spans(prod, None, "select_initial_waterfall_tier")
            .iter()
            .any(|s| s.contains("complexity <= 4"))
    {
        emit_w63(
            ctx,
            findings,
            "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
            Severity::High,
            "select_initial_waterfall_tier must route all complexities 1..=5 to LocalGpu first when online",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w63/inference.rs"))
        && prod.contains("DEFAULT_BURST_MODEL: &str = \"qwen35-2b\"")
    {
        emit_w63(
            ctx,
            findings,
            "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
            Severity::Medium,
            "agent-core DEFAULT_BURST_MODEL must be >=12B (gemma4-12b-it), not retired qwen35-2b",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-service/src/sweeps_ext.rs")
        || ctx.norm.ends_with("/w63/sweeps_ext.rs"))
        && prod.contains("optimize_kepler_duty_cycle")
        && !prod.contains("select_optimal_ampere_profile")
    {
        emit_w63(
            ctx,
            findings,
            "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
            Severity::High,
            "sweeps_ext.rs must use select_optimal_ampere_profile rather than Kepler duty-cycle model",
        );
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w63/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if !s.contains("evaluate_codebase_inactivity") || !s.contains("ActiveBusy") {
                emit_w63(
                    ctx,
                    findings,
                    "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
                    Severity::High,
                    "run_autocode_cycle must enforce dual-quiescence evaluate_codebase_inactivity and ActiveBusy Mac gate",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "resolve_task_from_ais_backlog") {
            if s.contains("Exploratory discovery pass:") {
                emit_w63(
                    ctx,
                    findings,
                    "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
                    Severity::High,
                    "resolve_task_from_ais_backlog must not synthesize non-backlog exploratory tasks",
                );
                return;
            }
        }
    }
}
