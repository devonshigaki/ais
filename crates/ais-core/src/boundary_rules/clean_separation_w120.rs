use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w120_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if is_srv {
        check_w120_srv_rust(ctx, findings);
        check_w120_srv_edge(ctx, findings);
    }
    if is_agents {
        check_w120_agents_rust(ctx, findings);
    }
}

fn check_w120_srv_rust(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-systemone.service")
        && ctx.raw.contains("Kev-0.8B")
        && ctx.raw.contains("-np 4")
        && !ctx.raw.contains("-c 8192")
    {
        emit(
            ctx,
            findings,
            "AGT-SYSTEMONE-4SLOT-MCP-OPENWORLD-AND-DELEGATION-001",
            Severity::High,
            "sovereign-systemone.service (-np 4) requires -c 8192 unified KV",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs") {
        let bad_bw = prod.contains("fn build_gigabyte_blackwell_64b_sram_packet(")
            && (!prod.contains("0x12")
                || !prod.contains("try_sync_gigabyte_blackwell_0x75")
                || extract_all_rust_fn_spans(
                    prod,
                    None,
                    "build_gigabyte_blackwell_64b_sram_packet",
                )
                .into_iter()
                .any(|s| s.contains("0x13") || s.contains("0xAA")));
        if bad_bw {
            emit(
                ctx,
                findings,
                "GPU-RGB-BLACKWELL-0X75-64B-SRAM-NO-FLASH-001",
                Severity::Critical,
                "daemon.rs must use 64B 0x75 volatile SRAM (0x12) with zero 0x13/0xAA",
            );
        }
        let bad_hue = prod.contains("struct OfficeHueFollower")
            && (!prod.contains("OFFICE_HUE_LIGHT_IDS")
                || !prod.contains("[\"1\", \"2\", \"4\"]")
                || extract_all_rust_fn_spans(prod, None, "trigger_true_crimson_flash")
                    .into_iter()
                    .any(|s| s.contains("/groups/0/action")));
        if bad_hue {
            emit(
                ctx,
                findings,
                "HUE-OFFICE-GROUP1-SCOPED-24X7-AMBIENT-SYNC-001",
                Severity::High,
                "daemon.rs must scope Hue mirroring/flashes to Office Group 1 [\"1\",\"2\",\"4\"]",
            );
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/pg_integrity.rs")
        && prod.contains("fn build_twenty_cursor_index_sql(")
        && (!prod.contains("_agentReport")
            || !prod.contains("ASC NULLS FIRST")
            || !prod.contains("position")
            || !prod.contains("enrich IS TRUE"))
    {
        emit(
            ctx,
            findings,
            "POSTGRES-TWENTY-POSITION-AND-AGENT-REPORT-INDEX-001",
            Severity::High,
            "pg_integrity.rs must index _agentReport, (position,id) NULLS FIRST & person enrich",
        );
    }
}

fn check_w120_srv_edge(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || !ctx.raw.contains("class SovereignEpochCoordinator")
    {
        return;
    }
    let has_fast_pk = ctx.raw.contains("loadFastOrInitSchema")
        && ctx.raw.contains("queued_webhooks_count")
        && ctx.raw.contains("dlq_webhooks_count");
    let hot_count = ctx
        .raw
        .find("getWebhookQueueCounts()")
        .and_then(|i| ctx.raw.get(i..i.saturating_add(450)))
        .is_some_and(|s| s.contains("SELECT COUNT(*)"));
    if !has_fast_pk || hot_count {
        emit(
            ctx,
            findings,
            "EDGE-DO-O1-COLD-WAKE-AND-WEBHOOK-COUNTS-001",
            Severity::Critical,
            "failover-worker.js must use O(1) single-PK cold wake & maintained webhook counts",
        );
    }
}

fn check_w120_agents_rust(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let bad_sys1 = ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        && prod.contains("systemone_gate:")
        && prod.contains("Semaphore::new(1)");
    let bad_mcp = ctx.norm.ends_with("crates/agent-mcp/src/lib.rs")
        && prod.contains("pub struct McpToolAnnotations")
        && !prod.contains("open_world_hint");
    let bad_del = ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        && prod.contains("pub fn enqueue_entity_task_full(")
        && !prod.contains("requires_approval_on_cross_role_delegation");
    if bad_sys1 || bad_mcp || bad_del {
        emit(
            ctx,
            findings,
            "AGT-SYSTEMONE-4SLOT-MCP-OPENWORLD-AND-DELEGATION-001",
            Severity::High,
            "agents must use 4-slot SystemOne, MCP openWorldHint & delegation non-escalation",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
