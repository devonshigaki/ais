use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w100_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w100_srv_udev(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w100_agents_rust(ctx, prod, findings);
        }
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if !ctx.pallets.contains(&PalletKind::FreshCredit) {
            check_w100_ais_core(ctx, prod, findings);
        }
    }
}

fn check_w100_ais_core(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/ais-core/src/risk.rs") || ctx.norm.ends_with("/w100/risk.rs"))
        && prod.contains("pub struct RiskAssessment")
        && (!prod.contains("compute_structural_issue_id") || !prod.contains("pub issue_id: String"))
    {
        emit_w100(
            ctx,
            findings,
            "AIS-BACKLOG-STABLE-ISSUE-ID-001",
            Severity::High,
            "risk.rs::RiskAssessment must expose deterministic line-shift-invariant issue_id via compute_structural_issue_id",
        );
    }
}

fn check_w100_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w100/autocode.rs"))
        && prod.contains("create_draft_pr")
        && (!prod.contains("AIS-Issue:") || !prod.contains("--verify-resolved"))
    {
        emit_w100(
            ctx,
            findings,
            "AGENT-PR-EXPLAINS-BACKLOG-ISSUE-ID-001",
            Severity::High,
            "autocode.rs PR creation must attribute AIS-Issue IDs and verify resolution via --verify-resolved before approving",
        );
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w100/autocode_portfolio.rs"))
        && prod.contains("fn select_prioritized_portfolio_indices")
    {
        for span in extract_all_rust_fn_spans(prod, None, "select_prioritized_portfolio_indices") {
            if !span.contains("living_backlog") && !span.contains("severity_band") {
                emit_w100(
                    ctx,
                    findings,
                    "AGENT-PORTFOLIO-SEVERITY-BAND-PROJECT-MATRIX-001",
                    Severity::High,
                    "select_prioritized_portfolio_indices must schedule via (severity_band, project_rank) using living_backlog.json",
                );
                break;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.ends_with("/w100/converge.rs"))
        && prod.contains("fn auto_converge_single_repo")
        && (!prod.contains("resolve_github_owner_repo") || !prod.contains("prune_stale_cargo_deps"))
    {
        emit_w100(
            ctx,
            findings,
            "AGENT-CONVERGE-GITHUB-SAFE-AND-DEPS-GC-001",
            Severity::High,
            "converge.rs::auto_converge_single_repo must protect GitHub-PR repos from ahead-local pushes and prune stale cargo debug/deps binaries",
        );
    }
}

fn check_w100_srv_udev(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/udev/99-flipper-presence.rules")
        || ctx.norm.ends_with("/w100/99-flipper-presence.rules"))
        && ctx.raw.contains("gatekeeper ssh-lock")
        && !ctx.raw.contains("sovereign-flipper-lockdown@")
    {
        emit_w100(
            ctx,
            findings,
            "SRV-UDEV-FLIPPER-LOCKDOWN-SERVICE-001",
            Severity::Critical,
            "99-flipper-presence.rules must dispatch ssh-lock/ssh-unlock via sovereign-flipper-lockdown@.service (not synchronous RUN+= inside systemd-udevd IPAddressDeny=any sandbox)",
        );
    }
}

fn emit_w100(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
