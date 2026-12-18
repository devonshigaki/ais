use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w65_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w65_agents(ctx, prod, findings);
        }
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w65/models.ini") {
        if let Some((_, rest)) = ctx.raw.split_once("[qwen3-coder-30b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("cpu-moe = true") || !sec.contains("ngl = 99") {
                emit_w65(
                    ctx,
                    findings,
                    "SRV-MOE-CPUMOE-FLASH-ATTN-AND-SAFE-DOCKER-PRUNE-001",
                    Severity::High,
                    "models.ini MoE presets must set cpu-moe = true and ngl = 99 so CUDA0 retains layer-0 Flash Attention",
                );
            }
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.ends_with("/w65/disk_healer.rs")
    {
        if prod.contains("docker") && prod.contains("\"volume\"") && prod.contains("\"prune\"") {
            emit_w65(
                ctx,
                findings,
                "SRV-MOE-CPUMOE-FLASH-ATTN-AND-SAFE-DOCKER-PRUNE-001",
                Severity::Critical,
                "disk_healer.rs must never run docker volume prune (only builder/image prune --filter until=24h)",
            );
            return;
        }
        let tick_calls_docker_prune = extract_all_rust_fn_spans(prod, None, "run_disk_healer_tick")
            .iter()
            .any(|t| t.contains("prune_stale_docker_build_cache_and_images_if_idle"));
        for s in extract_all_rust_fn_spans(prod, None, "prune_stale_autocode_deps_if_idle") {
            if !tick_calls_docker_prune
                && !s.contains("prune_stale_docker_build_cache_and_images_if_idle")
            {
                emit_w65(
                    ctx,
                    findings,
                    "SRV-MOE-CPUMOE-FLASH-ATTN-AND-SAFE-DOCKER-PRUNE-001",
                    Severity::High,
                    "disk_healer.rs must invoke prune_stale_docker_build_cache_and_images_if_idle",
                );
                return;
            }
        }
    }
}

fn emit_w65(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w65_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/sandbox.rs")
        || ctx.norm.ends_with("/w65/sandbox.rs")
    {
        if !prod.contains("\"crates/agent-loop/\"") || !prod.contains("\"crates/agent-harness/\"") {
            emit_w65(
                ctx,
                findings,
                "AGT-WHOLE-CRATE-LOOP-HARNESS-JAIL-AND-BRANCH-GC-001",
                Severity::Critical,
                "FORBIDDEN_EDIT_PREFIXES in sandbox.rs must lock whole crates/agent-loop/ and crates/agent-harness/",
            );
            return;
        }
        for s in extract_all_rust_fn_spans(prod, None, "drop") {
            if !s.contains("branch") || !s.contains("-D") {
                emit_w65(
                    ctx,
                    findings,
                    "AGT-WHOLE-CRATE-LOOP-HARNESS-JAIL-AND-BRANCH-GC-001",
                    Severity::High,
                    "WorktreeSandbox::drop must delete unpersisted autocode/* branch via git branch -D",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/mail_audit.rs")
        || ctx.norm.ends_with("/w65/mail_audit.rs")
    {
        if prod.contains("[SLA>{}h]") {
            emit_w65(
                ctx,
                findings,
                "AGT-EOD-EMAIL-STABLE-HASH-AND-CACHED-TRIAGE-001",
                Severity::High,
                "mail_audit.rs must use stable [SLA-BREACH] label rather than hourly-drifting [SLA>{}h]",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/support.rs")
        || ctx.norm.ends_with("/w65/support.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "enrich_eod_audit_with_ai_and_crm") {
            let has_cache =
                s.contains("TRIAGE_NOTE_CACHE") || s.contains("lookup_cached_triage_note");
            if s.contains("env.evidence_hash =") || !has_cache {
                emit_w65(
                    ctx,
                    findings,
                    "AGT-EOD-EMAIL-STABLE-HASH-AND-CACHED-TRIAGE-001",
                    Severity::High,
                    "enrich_eod_audit_with_ai_and_crm must use TRIAGE_NOTE_CACHE and never overwrite env.evidence_hash",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w65/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_targeted_cargo_tests") {
            if s.contains(".take(1000)") || !s.contains("--no-run") {
                emit_w65(
                    ctx,
                    findings,
                    "AGT-SINGLE-PASS-TEST-TAIL-AND-GH-WIP-STAMP-001",
                    Severity::High,
                    "run_targeted_cargo_tests must support --no-run single-pass compile and tail failure extraction (no .take(1000))",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs") || ctx.norm.ends_with("/w65/main.rs"))
        && !prod.contains("gh_wip_cap_until.txt")
    {
        emit_w65(
            ctx,
            findings,
            "AGT-SINGLE-PASS-TEST-TAIL-AND-GH-WIP-STAMP-001",
            Severity::High,
            "agent-loop main.rs --portfolio selection must filter on gh_wip_cap_until.txt",
        );
    }
}
