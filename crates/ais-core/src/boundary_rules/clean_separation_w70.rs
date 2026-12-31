use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w70_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w70_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w70_agents(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        check_w70_fc_separation(ctx, findings);
    }
}

fn emit_w70(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w70_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("sovereign-autocode.service")
        || ctx.norm.ends_with("/w70/sovereign-autocode.service")
    {
        let has_p0_order = ctx
            .raw
            .contains("/home/shigaki89/shigaki-srv,/home/shigaki89/ais,/home/shigaki89/agents")
            || (ctx.raw.contains("AUTOCODE_CONVERGE_SURFACES=freshcredit")
                && ctx.raw.contains("--portfolio /home/shigaki89/freshcredit,"));
        let has_research_dir = ctx.raw.contains("/home/shigaki89/research,")
            || ctx.raw.contains(",/home/shigaki89/research ")
            || ctx.raw.ends_with("/home/shigaki89/research");
        if ctx.raw.contains("Slice=burstllm.slice")
            || !ctx.raw.contains("Slice=autocode.slice")
            || !has_p0_order
            || has_research_dir
        {
            emit_w70(
                ctx,
                findings,
                "AUTOCODE-TIER-P0-DOMINANCE-001",
                Severity::High,
                "sovereign-autocode.service must run in autocode.slice with P0 or FreshCredit-converge portfolio ordering (excluding research)",
            );
        }
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
            || ctx.norm.ends_with("/w70/gpu_governor.rs")
        {
            if !prod.contains("/v1/model/acquire") || !prod.contains("/v1/model/release") {
                emit_w70(
                    ctx,
                    findings,
                    "GPU-SWAP-EPOCH-EXCLUSIVE-001",
                    Severity::High,
                    "gpu_governor.rs must expose /v1/model/acquire and /v1/model/release for exclusive single-GPU model swaps",
                );
            }
            return;
        }
        if ctx.norm.ends_with("crates/shigaki-srv/src/ops/steward.rs")
            || ctx.norm.ends_with("/w70/steward.rs")
        {
            for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_llama_launch") {
                if !s.contains("models_primary.ini") && !s.contains("--load-mode") {
                    emit_w70(
                        ctx,
                        findings,
                        "GPU-SWAP-EPOCH-EXCLUSIVE-001",
                        Severity::High,
                        "steward.rs::run_llama_launch must enable --models-preset models_primary.ini or --load-mode none to prevent host mmap page-cache spill",
                    );
                    return;
                }
            }
            return;
        }
        if (ctx
            .norm
            .ends_with("crates/shigaki-srv/src/ops/cold_vault.rs")
            || ctx.norm.ends_with("/w70/cold_vault.rs"))
            && (!prod.contains("check_archive_smart_circuit_breaker")
                || !prod.contains("COLD_VAULT_QUOTA_BYTES")
                || !prod.contains("is_in_dr_window_utc"))
        {
            emit_w70(
                ctx,
                findings,
                "SRV-COLD-VAULT-SMART-QUOTA-001",
                Severity::High,
                "cold_vault.rs must enforce SMART circuit breaker, 1.5 TiB DR headroom quota, and DR window pause",
            );
        }
    }
}

fn check_w70_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.ends_with("/w70/agent_loop_main.rs")
    {
        if prod.contains("--portfolio") && !prod.contains("select_prioritized_portfolio_indices") {
            emit_w70(
                ctx,
                findings,
                "AUTOCODE-TIER-P0-DOMINANCE-001",
                Severity::High,
                "agent-loop --portfolio must use select_prioritized_portfolio_indices (Tier-P0 shigaki-srv/ais/agents > Tier-P1 freshcredit/freshprotocol/simulator)",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        || ctx.norm.ends_with("/w70/cell_store.rs")
    {
        if !prod.contains("QUARANTINED_DLQ") || !prod.contains("fail_or_requeue_entity_task") {
            emit_w70(
                ctx,
                findings,
                "QUEUE-ZERO-DROP-DURABLE-INGRESS-001",
                Severity::High,
                "cell_store.rs entity_tasks must enforce fail_or_requeue_entity_task, priority aging, and QUARANTINED_DLQ conservation",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-core/src/crypto.rs") || ctx.norm.ends_with("/w70/crypto.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "prune_and_checkpoint_wal")
        {
            if !s.contains("wal_checkpoint(PASSIVE)") {
                emit_w70(
                    ctx,
                    findings,
                    "SQLITE-REPLAY-WAL-CHECKPOINT-001",
                    Severity::High,
                    "ReplayGuard::prune_and_checkpoint_wal must checkpoint replay.db WAL via PRAGMA wal_checkpoint(PASSIVE)",
                );
                return;
            }
        }
        if !prod.contains("fn prune_and_checkpoint_wal") {
            emit_w70(
                ctx,
                findings,
                "SQLITE-REPLAY-WAL-CHECKPOINT-001",
                Severity::High,
                "crypto.rs ReplayGuard must implement prune_and_checkpoint_wal to prevent replay.db-wal bloat",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.ends_with("/w70/research_gov.rs"))
        && (!prod.contains("is_allowed_osint_query") || prod.contains("flocksafety.com"))
    {
        emit_w70(
            ctx,
            findings,
            "PRIVACY-NO-PERSONAL-SURVEILLANCE-001",
            Severity::Critical,
            "research_gov.rs must enforce is_allowed_osint_query blocking ALPR/Flock/personal surveillance",
        );
    }
}

fn check_w70_fc_separation(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm == "Cargo.toml" || ctx.norm.ends_with("/w70/fc_cargo.toml") {
        let is_fc_ws = ctx.raw.contains("apps/product/engine") || ctx.norm.contains("/w70/");
        if is_fc_ws
            && (ctx.raw.contains("\"crates/sim-core\"")
                || ctx.raw.contains("\"crates/sim-runner\"")
                || ctx.raw.contains("\"crates/sim-service\"")
                || ctx.raw.contains("\"crates/blockchain-node\""))
        {
            emit_w70(
                ctx,
                findings,
                "REPO-SEPARATION-NO-SIM-CORE-IN-FC-001",
                Severity::High,
                "FreshCredit Cargo workspace must not re-embed extracted simulator/protocol crates (sim-core, sim-runner, sim-service, blockchain-node)",
            );
        }
    }
}
