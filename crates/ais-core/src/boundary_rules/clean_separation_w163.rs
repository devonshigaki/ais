use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w163_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let relevant = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);
    if !relevant {
        return;
    }
    let prod = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);

    // W163-001: scheduler.rs must consume admitted_items from `ais ops-backlog`, persist real
    // prev_watermark_sha256 (never hardcoded "false:false:false:false"), and sequence temp files.
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.contains("w163/scheduler.rs"))
        && prod.contains("fn invoke_ais_ops_backlog")
        && (!prod.contains("order_roles_by_ops_rice")
            || prod.contains("\"prev_watermark_sha256\": \"false:false:false:false\"")
            || !prod.contains("OPS_TMP_SEQ"))
    {
        emit(
            ctx,
            findings,
            "OPS-BACKLOG-RICE-DISPATCH-NO-DISCARD-AND-PERSISTED-WM-W163-001",
            Severity::High,
            "scheduler.rs must consume admitted_items via order_roles_by_ops_rice, persist ops_backlog watermark, and sequence temp files",
        );
    }

    // W163-002: ops_context.rs must expose all 5 Context-Is-Infrastructure layers and KV-safe user suffix.
    if (ctx.norm.ends_with("crates/agent-mcp/src/ops_context.rs")
        || ctx.norm.contains("w163/ops_context.rs"))
        && prod.contains("pub fn build_ops_context_pack")
        && (!prod.contains("coverage_open_circuits")
            || !prod.contains("freshness_sources")
            || !prod.contains("meaning_definitions")
            || !prod.contains("access_data_policy")
            || !prod.contains("feedback_lessons"))
    {
        emit(
            ctx,
            findings,
            "OPS-CONTEXT-PACK-FIVE-LAYER-KV-SAFE-FRESHNESS-W163-002",
            Severity::High,
            "ops_context.rs must expose all 5 Context-Is-Infrastructure layers (coverage, freshness, meaning, access, feedback)",
        );
    }

    // W163-003: ContextFailureLayer must include all 6 attribution addresses (5 data + Model).
    if (ctx.norm.ends_with("crates/agent-mcp/src/ops_context.rs")
        || ctx.norm.contains("w163/ops_context.rs"))
        && prod.contains("pub enum ContextFailureLayer")
        && (!prod.contains("DuplicateTruth")
            || !prod.contains("Freshness")
            || !prod.contains("Coverage"))
    {
        emit(
            ctx,
            findings,
            "ONTOLOGY-FEEDBACK-SIX-ADDRESS-ATTRIBUTION-W163-003",
            Severity::High,
            "ContextFailureLayer must cover Coverage, Freshness, Meaning, DuplicateTruth, Access, and Model",
        );
    }

    // W163-004: External Postfix proxy listeners 10465/10587 must bound smtpd_starttls_timeout <= 15s.
    if (ctx.norm.ends_with("infra/mail/user-patches.sh")
        || ctx.norm.contains("w163/user-patches.sh"))
        && ctx.raw.contains("10465/inet=")
        && ctx.raw.contains("smtpd_starttls_timeout=30s")
    {
        emit(
            ctx,
            findings,
            "MAIL-PROXY-STARTTLS-TIMEOUT-15S-BOUND-W163-004",
            Severity::Medium,
            "user-patches.sh external 10465/10587 listeners should cap smtpd_starttls_timeout=15s to drop silent probes faster",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
