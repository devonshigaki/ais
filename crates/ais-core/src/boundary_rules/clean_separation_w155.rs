use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w155_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_posthog_sdk_proxy_allowlist(ctx, findings);
    check_posthog_ivybridge_and_cow_bounds(ctx, findings);
    check_docker_compose_custody_no_anon(ctx, findings);
    check_agent_polyglot_converge_and_memo_backlog(ctx, findings);
    check_fc_clean_simulator_extraction_source(ctx, findings);
}

fn check_posthog_sdk_proxy_allowlist(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_dyn = ctx.norm.ends_with("infra/k8s/dynamic-k8s.yml")
        || ctx.norm.contains("w155/dynamic-k8s.yml");
    if !is_dyn {
        return;
    }
    let has_wild = ctx.raw.contains("PathPrefix(`/_fc_t`)")
        || ctx.raw.contains("PathPrefix(`/_zp_t`)")
        || ctx.raw.contains("PathPrefix(`/_tm_t`)");
    let has_rx = ctx.raw.contains("PathRegexp(`^/_fc_t/")
        || ctx.raw.contains("PathRegexp(`^/_zp_t/")
        || ctx.raw.contains("PathRegexp(`^/_tm_t/");
    if has_wild && !has_rx {
        emit(
            ctx,
            findings,
            "WEB-POSTHOG-SDK-PROXY-STRICT-ALLOWLIST-W155-001",
            Severity::Critical,
            "Traefik /_fc_t, /_zp_t, /_tm_t routers must use strict SDK PathRegexp allowlists",
        );
    }
}

fn check_posthog_ivybridge_and_cow_bounds(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_ovr = ctx
        .norm
        .ends_with("infra/posthog/docker-compose.sovereign.override.yml")
        || ctx.norm.contains("w155/posthog_override.yml");
    if !is_ovr {
        return;
    }
    let bad_isa = ctx.raw.contains("clickhouse-posthog:26.9")
        || ctx.raw.contains("clickhouse-server:26.8")
        || ctx.raw.contains("clickhouse-server:26.9")
        || ctx.raw.contains("clickhouse-server:26.10");
    let bad_cow = ctx.raw.contains("POSTHOG_GRANIAN_PRELOAD: 'true'")
        || ctx.raw.contains("--pool=solo")
        || !ctx.raw.contains("TRUSTED_PROXIES:");
    if bad_isa || bad_cow {
        emit(
            ctx,
            findings,
            "SRV-POSTHOG-IVYBRIDGE-COMPAT-AND-COW-BOUND-W155-002",
            Severity::Critical,
            "PostHog override must pin clickhouse 26.5-alpine, preload=false, TRUSTED_PROXIES",
        );
    }
}

fn check_docker_compose_custody_no_anon(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_custody = ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/custody.rs")
        || ctx.norm.contains("w155/custody.rs");
    if !is_custody {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if prod.contains("fn find_anonymous_docker_volume_mounts")
            && !prod.contains("is_anonymous_hex_volume_name")
        {
            emit(
                ctx,
                findings,
                "SRV-DOCKER-COMPOSE-CUSTODY-NO-ANON-VOLUMES-W155-003",
                Severity::High,
                "verify/custody.rs must reject anonymous 64-hex Docker volumes on compose projects",
            );
        }
    }
}

fn check_agent_polyglot_converge_and_memo_backlog(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let is_converge = ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.contains("w155/converge.rs");
    if is_converge {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("fn try_pick_and_verify_ref")
                && !prod.contains("join(\"Cargo.toml\").is_file()")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-CONVERGE-POLYGLOT-GATE-AND-MEMOIZED-BACKLOG-W155-004",
                    Severity::High,
                    "converge.rs must gate cargo check on Cargo.toml for TS/Next.js repos",
                );
            }
        }
    }
    let is_autocode = ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w155/autocode.rs");
    if is_autocode {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("fn resolve_task_from_ais_backlog")
                && !prod.contains("backlog_snapshot_cache")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-CONVERGE-POLYGLOT-GATE-AND-MEMOIZED-BACKLOG-W155-004",
                    Severity::High,
                    "autocode.rs must memoize (surface, head_sha) backlog items across lanes",
                );
            }
        }
    }
}

fn check_fc_clean_simulator_extraction_source(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc_sim = ctx.norm.starts_with("crates/sim-core/Cargo.toml")
        || ctx.norm.starts_with("crates/sim-runner/Cargo.toml")
        || ctx.norm.starts_with("apps/product/simulator/Cargo.toml")
        || ctx.norm.contains("w155/fc_sim_manifest/Cargo.toml");
    if is_fc_sim && ctx.pallets.contains(&PalletKind::FreshCredit) {
        emit(
            ctx,
            findings,
            "FC-CLEAN-REPO-SEPARATION-GITIGNORED-RESIDUE-W155-005",
            Severity::High,
            "In-tree simulator manifest detected inside FreshCredit; keep simulator external",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
