use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w156_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_posthog_granian_and_retention(ctx, findings);
    check_watchdog_finite_and_openmetrics(ctx, findings);
    check_autocode_debug0_and_ref_gc(ctx, findings);
    check_fc_zero_residue_parity(ctx, findings);
    check_dual_plane_and_paginated_funnel(ctx, findings);
}

fn parse_granian_max_rss_mib(raw: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("GRANIAN_WORKERS_MAX_RSS:")?;
        rest.trim()
            .trim_matches(|c| c == '\'' || c == '"')
            .parse::<u64>()
            .ok()
    })
}

fn check_posthog_granian_and_retention(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_ovr = ctx
        .norm
        .ends_with("infra/posthog/docker-compose.sovereign.override.yml")
        || ctx.norm.contains("w156/posthog_override.yml");
    if is_ovr
        && (parse_granian_max_rss_mib(ctx.raw).is_some_and(|rss| rss < 1800)
            || !ctx.raw.contains("CELERY_MAX_MEMORY_PER_CHILD:")
            || !ctx.raw.contains("WEB_CONCURRENCY:"))
    {
        emit(
            ctx,
            findings,
            "SRV-POSTHOG-GRANIAN-RSS-AND-RETENTION-BOUNDS-W156-001",
            Severity::Critical,
            "PostHog override must keep GRANIAN_WORKERS_MAX_RSS >= 1800 and bound Celery memory/concurrency",
        );
    }
}

fn check_watchdog_finite_and_openmetrics(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.contains("w156/scheduler.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("tasks.spawn(run_research_catchup_worker")
                || prod.contains("tasks.spawn(run_exemplar_warmup_worker")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-WATCHDOG-FINITE-TASK-SEPARATION-AND-OPENMETRICS-W156-002",
                    Severity::Critical,
                    "Finite boot/catchup workers must run on tokio::spawn, never inside FleetWatchdog JoinSet",
                );
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.contains("w156/converge.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("fn write_supervisor_telemetry")
                && (!prod.contains("# HELP shigaki_autocode_wedged_healed")
                    || !prod.contains("# TYPE shigaki_autocode_wedged_healed gauge"))
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-WATCHDOG-FINITE-TASK-SEPARATION-AND-OPENMETRICS-W156-002",
                    Severity::High,
                    "converge.rs supervisor telemetry must emit OpenMetrics # HELP/# TYPE headers atomically",
                );
            }
        }
    }
}

fn check_autocode_debug0_and_ref_gc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/systemd/sovereign-autocode.service")
        || ctx.norm.contains("w156/sovereign-autocode.service"))
        && ctx.raw.contains("CARGO_PROFILE_DEV_DEBUG=0")
        && !ctx.raw.contains("CARGO_PROFILE_TEST_DEBUG=0")
    {
        emit(
            ctx,
            findings,
            "AGENT-AUTOCODE-POOLED-WORKTREE-MTIME-AND-UNIFIED-DEBUG0-W156-003",
            Severity::High,
            "sovereign-autocode.service must set CARGO_PROFILE_TEST_DEBUG=0 alongside DEV_DEBUG=0",
        );
    }
    if ctx.norm.ends_with("crates/agent-loop/src/sandbox.rs")
        || ctx.norm.contains("w156/sandbox.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("impl Drop for WorktreeSandbox") && !prod.contains("--detach") {
                emit(
                    ctx,
                    findings,
                    "AGENT-AUTOCODE-POOLED-WORKTREE-MTIME-AND-UNIFIED-DEBUG0-W156-003",
                    Severity::High,
                    "sandbox.rs must detach reusable lane worktrees in place to preserve Cargo mtimes",
                );
            }
        }
    }
}

fn check_fc_zero_residue_parity(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_bad = ctx.norm.starts_with("crates/sim-core/")
        || ctx.norm.starts_with("crates/sim-runner/")
        || ctx.norm.contains("w156/fc_sim_residue/");
    if is_bad && ctx.pallets.contains(&PalletKind::FreshCredit) {
        emit(
            ctx,
            findings,
            "FC-CLEAN-SEPARATION-ZERO-RESIDUE-AND-AIS-PARITY-W156-004",
            Severity::High,
            "Extracted simulator directory residue detected inside FreshCredit",
        );
    }
}

fn check_dual_plane_and_paginated_funnel(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w156/lead_single.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("fn run_deep_person_company_dossier_pass")
                && (prod.contains("leadTier%5Beq%5D%3AWARM_FIT&limit=50")
                    || !prod.contains("find_next_cursor_dossier_person"))
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-DUAL-PLANE-LOCAL-OPS-AND-PAGINATED-LEAD-FUNNEL-W156-005",
                    Severity::Critical,
                    "lead_single.rs dossier sweep must use cursor pagination, never unpaginated ?limit=50 queries",
                );
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.contains("w156/inference.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("enum SovereignInferenceMode")
                && !prod.contains("LocalWhileAutocodeExternal")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-DUAL-PLANE-LOCAL-OPS-AND-PAGINATED-LEAD-FUNNEL-W156-005",
                    Severity::High,
                    "SovereignInferenceMode must preserve LocalWhileAutocodeExternal dual-plane routing",
                );
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
