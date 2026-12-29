use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w135_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if (ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
        && ctx.norm.ends_with("infra/tuning/models.ini")
    {
        if let Some((_, rest)) = ctx.raw.split_once("[gemma4-12b-it-mtp]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if sec.contains("c = 16384") {
                emit(
                    ctx,
                    findings,
                    "MODEL-ALIGN-GEMMA4-32K-AND-PRIMARY-Q5-PARITY-W135-002",
                    Severity::Medium,
                    "models.ini [gemma4-12b-it-mtp] has 2,130 MiB free VRAM headroom; upgrade c = 16384 -> 32768",
                );
            }
        }
        if let Some((_, rest)) = ctx.raw.split_once("[qwen35-9b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if sec.contains("Qwen3.5-9B-Q4_K_M.gguf") || sec.contains("c = 16384") {
                emit(
                    ctx,
                    findings,
                    "MODEL-ALIGN-GEMMA4-32K-AND-PRIMARY-Q5-PARITY-W135-002",
                    Severity::Medium,
                    "models.ini [qwen35-9b] fallback drifts from models_primary.ini (must use Qwen3.5-9B-Q5_K_M.gguf & c = 32768)",
                );
            }
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        let Some(prod) = ctx.rust_prod.as_deref() else {
            return;
        };
        if ctx.norm.ends_with("bench_c04.rs")
            || ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        {
            for body in extract_all_rust_fn_spans(prod, None, "check_turn_budget") {
                if body.contains("spent_usd > max_task_usd") || !body.contains(">=") {
                    emit(
                        ctx,
                        findings,
                        "AUTOCODE-TASK-BUDGET-INCLUSIVE-CEILING-W135-001",
                        Severity::High,
                        "check_turn_budget must enforce inclusive ceiling (spent_usd >= max_task_usd => Err)",
                    );
                }
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
