use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w102_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w102_agents(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w102_srv(ctx, prod, findings);
    }
}

fn check_w102_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w102/autocode.rs"))
        && prod
            .contains("let is_ais_repo = worktree.join(\"crates/ais-core/Cargo.toml\").is_file()")
    {
        emit_w102(
            ctx,
            findings,
            "AGENT-NO-VENDORED-AIS-EDIT-IN-CONSUMERS-001",
            Severity::High,
            "autocode.rs must check surface_name == \"ais\" (never vendored crates/ais-core/Cargo.toml) to avoid editing vendored AIS inside consumer repos",
        );
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.ends_with("/w102/agent_loop_main.rs"))
        && prod.contains("fn collect_dirty_files_for_repo")
    {
        for span in extract_all_rust_fn_spans(prod, None, "collect_dirty_files_for_repo") {
            if span.contains(".take(128)") {
                emit_w102(
                    ctx,
                    findings,
                    "AGENT-MAC-DIRTY-FILES-UNTRUNCATED-AND-EDIT-GUARDED-001",
                    Severity::High,
                    "collect_dirty_files_for_repo must not silently truncate dirty MacBook files at 128; raise cap to >=2048 and emit fail-closed overflow flag",
                );
                break;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-service/src/lib.rs")
        || ctx.norm.ends_with("/w102/agent_service_lib.rs"))
        && prod.contains("fn ingest_mac_presence")
    {
        for span in extract_all_rust_fn_spans(prod, None, "ingest_mac_presence") {
            if span.contains("16 * 1024") {
                emit_w102(
                    ctx,
                    findings,
                    "AGENT-MAC-DIRTY-FILES-UNTRUNCATED-AND-EDIT-GUARDED-001",
                    Severity::High,
                    "ingest_mac_presence must allow >=256 KiB payloads so full MacBook dirty_files_by_repo snapshots do not fail with HTTP 413",
                );
                break;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.ends_with("/w102/agent_loop_main_wip.rs"))
        && prod.contains("SKIP_ALL_PORTFOLIO_REPOS_ACTIVE_OR_CAPPED")
        && !prod.contains("wip_fallthrough")
        && !prod.contains("skip_surfaces")
    {
        emit_w102(
            ctx,
            findings,
            "AGENT-PORTFOLIO-WIP-CAP-FALLTHROUGH-001",
            Severity::Medium,
            "agent-loop main.rs portfolio loop must fall through to the next ranked repo when a surface returns a WIP-cap deferral",
        );
    }
}

fn check_w102_srv(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/timers/vault_unseal.rs")
        || ctx.norm.ends_with("/w102/vault_unseal.rs"))
        && prod.contains("fn heal_stale_hrana_baton_clients")
        && !prod.contains("hrana_baton_proc")
    {
        emit_w102(
            ctx,
            findings,
            "SRV-HRANA-HEAL-PROC-INCARNATION-GATE-001",
            Severity::Medium,
            "vault_unseal.rs::heal_stale_hrana_baton_clients must gate k3s kubectl calls via local /proc sqld (pid, starttime) incarnation stamp",
        );
    }
}

fn emit_w102(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
