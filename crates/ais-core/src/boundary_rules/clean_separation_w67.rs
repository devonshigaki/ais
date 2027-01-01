use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w67_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w67_srv_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w67_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w67_agents_rust(ctx, prod, findings);
        }
    }
}

fn emit_w67(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w67_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w67/models.ini") {
        let mut cur_sec = String::new();
        for raw_line in ctx.raw.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') && line.ends_with(']') {
                cur_sec = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            if line.starts_with("sleep-idle-seconds") && !line.ends_with("-1") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001",
                    Severity::High,
                    "Every preset in models.ini must keep sleep-idle-seconds = -1 (prevent fit.cpp:572 crash)",
                );
                return;
            }
            if cur_sec.contains("-a3b") && line.contains("spec-type") && line.contains("ngram-") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001",
                    Severity::High,
                    "CPU-MoE *-a3b presets must not enable spec-type = ngram-* batch verification (destroys MoE sparsity on DDR3)",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("sovereign-systemone.service")
        || ctx.norm.ends_with("/w67/sovereign-systemone.service")
        || ctx.norm.ends_with("sovereign-embed.service")
        || ctx.norm.ends_with("/w67/sovereign-embed.service"))
        && ctx.raw.contains("llama-server-cuda")
        && !ctx.raw.contains("--poll 0")
    {
        emit_w67(
            ctx,
            findings,
            "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001",
            Severity::Medium,
            "Persistent llama-server units (systemone, embed) must pass --poll 0 to avoid worker spin",
        );
    }
}

fn check_w67_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w67/disk_healer.rs")
    {
        let has_lock_exists = prod
            .lines()
            .any(|l| (l.contains(".lock") || l.contains("lock_name")) && l.contains(".exists()"))
            || prod.contains("-deploy.lock\").exists()");
        if has_lock_exists {
            emit_w67(
                ctx,
                findings,
                "SRV-NO-LOCKFILE-EXISTS-LIVENESS-001",
                Severity::Critical,
                "disk_healer.rs must never check deploy lockfile liveness via .exists(); use non-blocking flock across all deploy locks",
            );
            return;
        }
        for s in extract_all_rust_fn_spans(prod, None, "prune_unused_tagged_docker_images_unlocked")
        {
            if !s.contains("\"--digests\"") || !s.contains("resolve_gc_image_target") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-SABLIER-DIGEST-AND-TAG-SAFE-GC-001",
                    Severity::Critical,
                    "prune_unused_tagged_docker_images_unlocked must inspect --digests and protect container ImageIDs and @sha256: refs",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w67/host_ops.rs")
    {
        for fn_name in ["run_build_deploy", "run_self_deploy"] {
            for s in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !s.contains("deploy_cargo_target_dir") {
                    emit_w67(
                        ctx,
                        findings,
                        "SRV-ALL-DEPLOYS-PRO-SSD-CARGO-TARGET-001",
                        Severity::High,
                        "All host_ops.rs cargo deploy paths must redirect CARGO_TARGET_DIR to /mnt/pro_ssd/cargo_target via deploy_cargo_target_dir",
                    );
                    return;
                }
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/pro_ssd.rs")
        || ctx.norm.ends_with("/w67/pro_ssd.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_ais_promote") {
            if !s.contains("deploy_cargo_target_dir") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-ALL-DEPLOYS-PRO-SSD-CARGO-TARGET-001",
                    Severity::High,
                    "run_ais_promote must redirect CARGO_TARGET_DIR to /mnt/pro_ssd/cargo_target via deploy_cargo_target_dir",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/flipper.rs")
        || ctx.norm.ends_with("/w67/flipper.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "verify_pam_gate") {
            if !s.contains("evaluate_uid0_non_elevation") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-PAM-SSHD-ANCESTOR-AND-UID0-PARITY-001",
                    Severity::High,
                    "verify_pam_gate must handle root-owned sshd ancestors and /proc real-UID-0 daemon non-elevation safely",
                );
                return;
            }
        }
    }
}

fn check_w67_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w67/gemini.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "resolve_burst_model") {
            if !s.contains("allows_large_31g_burst_preset") {
                emit_w67(
                    ctx,
                    findings,
                    "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001",
                    Severity::High,
                    "resolve_burst_model must gate >20 GiB multi-shard presets (qwen4-35b-a3b) on >= 48 GiB host physical RAM",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/support.rs")
        || ctx.norm.ends_with("/w67/support.rs")
    {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_entity_eod_email_audit")
        {
            if !s.contains("lookup_cached_systemone_verdict") {
                emit_w67(
                    ctx,
                    findings,
                    "AGT-SYSTEMONE-CACHE-CLEAN-RESET-AND-WATERFALL-BUDGET-001",
                    Severity::High,
                    "run_entity_eod_email_audit must cache SystemOne triage verdicts across static EOD inbox items",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w67/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "resolve_task_from_ais_backlog") {
            if s.contains("\"--limit\", \"10\"") {
                emit_w67(
                    ctx,
                    findings,
                    "AGT-SYSTEMONE-CACHE-CLEAN-RESET-AND-WATERFALL-BUDGET-001",
                    Severity::High,
                    "resolve_task_from_ais_backlog must query --limit >= 40 so jailed top-10 crates never blind ranks 11+",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if !s.contains("stage2_start.elapsed()")
                || s.contains("if v_after.compile_errors > 0 && ran_local")
            {
                emit_w67(
                    ctx,
                    findings,
                    "AGT-SYSTEMONE-CACHE-CLEAN-RESET-AND-WATERFALL-BUDGET-001",
                    Severity::High,
                    "run_autocode_cycle must reserve Stage-2 deadline post-V0 and reset_worktree_clean on any failed ran_local parity",
                );
                return;
            }
        }
    }
}
