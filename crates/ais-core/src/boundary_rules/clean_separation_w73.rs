use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w73_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w73_sqlite_wal(ctx, prod, findings);
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w73_srv(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w73_agents(ctx, prod, findings);
    }
}

fn emit_w73(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w73_sqlite_wal(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_wal_target = ctx.norm.ends_with("crates/agent-core/src/outbox.rs")
        || ctx.norm.ends_with("crates/agent-core/src/crypto.rs")
        || ctx
            .norm
            .ends_with("crates/agent-core/src/freshprotocol_bridge.rs")
        || ctx.norm.ends_with("crates/agent-core/src/agent_store.rs")
        || (ctx
            .norm
            .ends_with("crates/agent-loop/src/external_models.rs")
            || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || ctx.norm.ends_with("/w73/sqlite_wal.rs");
    if is_wal_target && prod.contains("journal_mode=WAL") && !prod.contains("journal_size_limit") {
        emit_w73(
            ctx,
            findings,
            "SQLITE-WAL-JOURNAL-SIZE-LIMIT-001",
            Severity::High,
            "Every journal_mode=WAL SQLite opener must configure PRAGMA journal_size_limit to bound -wal growth",
        );
    }
}

fn check_w73_srv(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/gcs_vault.rs")
        || ctx.norm.ends_with("/w73/gcs_vault.rs"))
        && prod.contains("fn post_sqld_pipeline")
    {
        for s in extract_all_rust_fn_spans(prod, None, "post_sqld_pipeline") {
            if !s.contains("\"Host\"") {
                emit_w73(
                    ctx,
                    findings,
                    "SQLD-PODIP-HOST-HEADER-001",
                    Severity::High,
                    "post_sqld_pipeline must attach explicit Host header so PodIP sqld requests never resolve Namespace 10",
                );
                return;
            }
        }
    }
}

fn check_w73_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-service/src/ai_gateway.rs")
        || ctx.norm.ends_with("/w73/ai_gateway.rs")
    {
        let sse_masked = prod.contains("SsePiiHoldback")
            && prod.contains("pii_holdback")
            && prod.contains("mask_gateway_pii");
        let tool_masked = extract_all_rust_fn_spans(prod, None, "dispatch_internal_bridge_tools")
            .iter()
            .all(|s| s.contains("mask_gateway_pii"));
        let p0_embed = prod.contains("embed_text_with_priority");
        if !sse_masked || !tool_masked || !p0_embed {
            emit_w73(
                ctx,
                findings,
                "AGENT-SSE-AND-TOOL-PII-MASK-001",
                Severity::High,
                "ai_gateway.rs must enforce SsePiiHoldback streaming masking, tool-result PII masking, and P0 embed_text_with_priority",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.ends_with("/w73/loop_main.rs"))
        && prod.contains("fn collect_mac_idle_snapshot")
        && !prod.contains("dirty_repo_names")
    {
        emit_w73(
            ctx,
            findings,
            "AUTOCODE-PER-REPO-DIRTY-ISOLATION-001",
            Severity::High,
            "collect_mac_idle_snapshot must emit dirty_repo_names so dirty sibling repos do not starve clean targets",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.ends_with("/w73/sensors.rs"))
        && !prod.contains("classify_macbook_gate_for_surface")
    {
        emit_w73(
            ctx,
            findings,
            "AUTOCODE-PER-REPO-DIRTY-ISOLATION-001",
            Severity::High,
            "sensors.rs must expose classify_macbook_gate_for_surface for per-surface Mac quiescence",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/billing.rs")
        || ctx.norm.ends_with("/w73/billing.rs"))
        && prod.contains("billing.stripe_summary")
        && (!prod.contains("STRIPE_SECRET") || !prod.contains("LOB_SECRET"))
    {
        emit_w73(
            ctx,
            findings,
            "AGENT-BILLING-CHARTER-KEY-GATE-001",
            Severity::Medium,
            "billing.rs must gate billing.stripe_summary and billing.lob_status calls on keyring secret presence",
        );
    }
}
