use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w101_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w101_agents(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w101_srv(ctx, prod, findings);
    }
    check_w101_ais_core(ctx, prod, findings);
}

fn check_w101_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w101/autocode.rs"))
        && prod.contains("fn resolve_web_binary_path")
        && !prod.contains("resolve_surface_name_for_worktree")
    {
        emit_w101(
            ctx,
            findings,
            "AGENT-WORKTREE-SURFACE-NAME-EXTRACTION-001",
            Severity::High,
            "autocode.rs must resolve <surface> via resolve_surface_name_for_worktree (never raw worktree.file_name() == 'run-<ts>-<pid>')",
        );
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.ends_with("/w101/converge.rs"))
        && prod.contains("fn refresh_canonical_ais_backlog")
        && !prod.contains(".converge_stamp")
    {
        emit_w101(
            ctx,
            findings,
            "AGENT-CONVERGE-STAMP-AND-WIP-CAP-PARITY-001",
            Severity::High,
            "converge.rs must gate refresh_canonical_ais_backlog with .converge_stamp state digest so unchanged ticks skip full AIS scans",
        );
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.ends_with("/w101/agent_loop_main.rs"))
        && prod.contains("AUTOCODE_MAX_OPEN_PRS")
        && prod.contains(".unwrap_or(5)")
    {
        emit_w101(
            ctx,
            findings,
            "AGENT-CONVERGE-STAMP-AND-WIP-CAP-PARITY-001",
            Severity::High,
            "agent-loop main.rs must not clamp portfolio_wip_cap (8/6/2) down to 5 when AUTOCODE_MAX_OPEN_PRS is unset",
        );
    }
    if (ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.ends_with("/w101/crm_analytics.rs"))
        && prod.contains("fn fetch_x_recent_search")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_x_recent_search") {
            if !span.contains("cooldown") && !span.contains("COOLDOWN") {
                emit_w101(
                    ctx,
                    findings,
                    "AGENT-X-SEARCH-4XX-AUTH-COOLDOWN-001",
                    Severity::Medium,
                    "crm_analytics.rs::fetch_x_recent_search must enforce bounded 401/403 auth cooldown per bearer digest",
                );
                break;
            }
        }
    }
}

fn check_w101_srv(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/timers/wal_stream.rs")
        || ctx.norm.ends_with("/w101/wal_stream.rs"))
        && prod.contains("fn ship_core_sqld_deltas")
    {
        for span in extract_all_rust_fn_spans(prod, None, "ship_core_sqld_deltas") {
            let cand_pos = span.find("collect_sqld_delta_candidates");
            let ready_pos = span.find("sqld_is_ready");
            if let (Some(cp), Some(rp)) = (cand_pos, ready_pos) {
                if rp < cp {
                    emit_w101(
                        ctx,
                        findings,
                        "SRV-WAL-STREAM-CANDIDATE-FIRST-NETNS-001",
                        Severity::Medium,
                        "wal_stream.rs::ship_core_sqld_deltas must evaluate collect_sqld_delta_candidates before calling sqld_is_ready()",
                    );
                    break;
                }
            } else if ready_pos.is_some() && cand_pos.is_none() {
                emit_w101(
                    ctx,
                    findings,
                    "SRV-WAL-STREAM-CANDIDATE-FIRST-NETNS-001",
                    Severity::Medium,
                    "wal_stream.rs::ship_core_sqld_deltas must check local delta candidates before opening pod netns",
                );
                break;
            }
        }
    }
}

fn check_w101_ais_core(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/ais-core/src/risk.rs") || ctx.norm.ends_with("/w101/risk.rs"))
        && prod.contains("fn format_short_rule_tag")
        && !ctx.pallets.contains(&PalletKind::FreshCredit)
        && !prod.contains("strip_prefix(\"AIS-\")")
    {
        emit_w101(
            ctx,
            findings,
            "AIS-ISSUE-ID-SINGLE-PREFIX-AND-VENDOR-EXEMPT-001",
            Severity::Medium,
            "risk.rs::format_short_rule_tag must strip leading AIS- prefix to prevent double AIS-AIS- issue IDs",
        );
    }
}

fn emit_w101(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
