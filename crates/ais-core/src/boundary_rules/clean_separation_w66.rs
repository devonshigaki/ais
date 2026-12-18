use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w66_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w66_srv(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        check_w66_agents(ctx, prod, findings);
    }
}

fn check_w66_srv(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w66/beta_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "build_and_import_beta_images") {
            if !s.contains("deploy_cargo_target_dir") || !s.contains("fuse-ld=lld") {
                emit_w66(
                    ctx,
                    findings,
                    "SRV-PROM-UPS-750W-BETA-PRO-SSD-AND-SAFE-IMAGE-GC-001",
                    Severity::High,
                    "beta_deploy.rs build_and_import_beta_images must redirect CARGO_TARGET_DIR via deploy_cargo_target_dir and link with lld",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w66/disk_healer.rs")
    {
        let mut spans =
            extract_all_rust_fn_spans(prod, None, "prune_unused_tagged_docker_images_unlocked");
        if spans.is_empty() {
            spans =
                extract_all_rust_fn_spans(prod, None, "prune_unused_tagged_docker_images_if_idle");
        }
        for s in spans {
            if !s.contains("collect_protected_container_images")
                || !s.contains("protected.len() < 15")
            {
                emit_w66(
                    ctx,
                    findings,
                    "SRV-PROM-UPS-750W-BETA-PRO-SSD-AND-SAFE-IMAGE-GC-001",
                    Severity::Critical,
                    "prune_unused_tagged_docker_images_if_idle must fail-closed on collect_protected_container_images (>= 15 protected Sablier/K8s/Compose refs)",
                );
                return;
            }
        }
    }
}

fn check_w66_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/agent-harness/src/ampere_autoresearch.rs")
        || ctx.norm.ends_with("/w66/ampere_autoresearch.rs")
    {
        if prod.contains("pending_pin_until_ratified")
            || (prod.contains("ups_nominal_w=330.0") || prod.contains("ups_cap_w=280.0"))
        {
            emit_w66(
                ctx,
                findings,
                "AGT-AMPERE-PIN-1000W-AND-NO-RETIRED-SPEC-001",
                Severity::Critical,
                "ampere_autoresearch.rs must pin LOCKED_AMPERE_EVALUATOR_SHA256 and use 1000W/800W CyberPower UPS envelope",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w66/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_local_tool_loop_inner") {
            if !s.contains("last_fast_check") {
                emit_w66(
                    ctx,
                    findings,
                    "AGT-FAST-CARGO-LLD-MEMO-AND-LIB-PARTITION-001",
                    Severity::High,
                    "run_local_tool_loop_inner must memoize run_fast_check across unchanged worktree diff digests",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_targeted_cargo_tests") {
            if !s.contains("apply_fast_cargo_env") {
                emit_w66(
                    ctx,
                    findings,
                    "AGT-FAST-CARGO-LLD-MEMO-AND-LIB-PARTITION-001",
                    Severity::High,
                    "run_targeted_cargo_tests must apply uniform apply_fast_cargo_env (ld.lld + CARGO_INCREMENTAL=0)",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/main.rs") || ctx.norm.ends_with("/w66/main.rs") {
        for s in extract_all_rust_fn_spans(prod, None, "cmd_mac_idle_serve") {
            if !s.contains("authorize_mac_idle_http_request") || !s.contains("is_loopback_bind") {
                emit_w66(
                    ctx,
                    findings,
                    "AGT-MAC-IDLE-SERVE-BEARER-CT-AUTH-001",
                    Severity::Critical,
                    "cmd_mac_idle_serve must enforce constant-time Bearer auth and refuse non-loopback bind without >=16-char AGENT_MACBOOK_API_TOKEN",
                );
                return;
            }
        }
    }
}

fn emit_w66(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
