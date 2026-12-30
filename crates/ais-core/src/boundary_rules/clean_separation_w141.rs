use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w141_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if !agt_or_core {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        && prod.contains("fn compact_openai_messages_for_slot")
        && !prod.contains("last_user_idx")
    {
        emit(
            ctx,
            findings,
            "AGT-COMPACT-PRESERVES-USER-TURN-W141-001",
            Severity::Critical,
            "compact_openai_messages_for_slot must bound compaction by last_user_idx so Qwen/Bonsai Jinja never throws 'No user query found in messages'",
        );
    }

    if ctx.norm.ends_with("crates/agent-service/src/ai_gateway.rs")
        && prod.contains("fn run_streaming_ai_chat")
        && (!prod.contains("external_tools") || !prod.contains("Runtime Model Identity"))
    {
        emit(
            ctx,
            findings,
            "AGT-GATEWAY-NO-INTERNAL-TOOL-LEAK-W141-002",
            Severity::High,
            "ai_gateway.rs must never leak internal secretary_* tools over SSE and must inject Runtime Model Identity",
        );
    }

    if ctx.norm.ends_with("crates/agent-service/src/ai_gateway.rs")
        && prod.contains("fn ai_drive_download")
        && (!prod.contains("is_safe_sovereign_drive_filename")
            || !prod.contains("default-src 'none'; sandbox"))
    {
        emit(
            ctx,
            findings,
            "AGT-DRIVE-SIGNED-DOWNLOAD-SANDBOX-W141-003",
            Severity::Critical,
            "ai_gateway.rs::ai_drive_download must enforce entity/filename confinement, HMAC verification, and CSP sandbox headers",
        );
    }

    if ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        && prod.contains("fn enrich_qualified_unenriched_batch")
        && !prod.contains("if enriched_count == 0")
    {
        emit(
            ctx,
            findings,
            "AGT-LEAD-EMPTY-BATCH-DOSSIER-FALLTHROUGH-W141-004",
            Severity::High,
            "lead_single.rs::enrich_qualified_unenriched_batch must fall through to run_deep_person_company_dossier_pass when enriched_count == 0",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
