use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round143_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_ag {
        if (ctx.norm.ends_with("agent-loop/src/autocode.rs")
            || ctx.norm.contains("r143/autocode.rs"))
            && (!prod.contains("AutocodeExecutionMode::SovereignLocal")
                || !prod.contains("extract_webm_scene_keyframes"))
        {
            findings.push(make_finding(
                "AI-SOVEREIGN-LOCAL-ZERO-GEMINI-FALLBACK-001",
                Severity::Critical,
                "autocode.rs must support AutocodeExecutionMode::SovereignLocal (zero Gemini API key) and bounded local ffmpeg keyframe extraction",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if (ctx.norm.ends_with("agent-loop/src/prompts.rs") || ctx.norm.contains("r143/prompts.rs"))
            && !prod.contains("=== RATIFIED EXECUTION MANIFEST ===")
        {
            findings.push(make_finding(
                "AI-PROMPT-MANIFEST-NO-TAIL-LOSS-001",
                Severity::High,
                "prompts.rs extract_confirmed_findings must extract '=== RATIFIED EXECUTION MANIFEST ===' before tail truncation",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if (ctx.norm.ends_with("agent-harness/src/lib.rs") || ctx.norm.contains("r143/harness.rs"))
            && (!prod.contains("spawn_gpu_slot_heartbeat") || !prod.contains("/v1/gpu/heartbeat"))
        {
            findings.push(make_finding(
                "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001",
                Severity::High,
                "agent-harness GovernorClient must provide RAII spawn_gpu_slot_heartbeat calling /v1/gpu/heartbeat",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if is_srv
        && (ctx.norm.ends_with("shigaki-srv/src/ops/host_ops.rs")
            || ctx.norm.contains("r143/host_ops.rs"))
        && !prod.contains("include_str!(\"../../../../infra/tuning/models.ini\")")
        && (!prod.contains("--no-mmap")
            || !prod.contains("no-mmap = true")
            || !prod.contains("no-mmproj = true"))
    {
        findings.push(make_finding(
            "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001",
            Severity::Critical,
            "host_ops.rs RTX 3060 config must set --no-mmap / no-mmap = true and no-mmproj = true globally to prevent aiops.slice 5120M OOM",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_core
        && (ctx.norm.ends_with("ais-cli/src/main.rs") || ctx.norm.contains("r143/ais_cli.rs"))
        && (!prod.contains("scan_all_workspace_opportunities")
            || !prod.contains("Top complex functions:"))
    {
        findings.push(make_finding(
            "AIS-BACKLOG-OPPORTUNITY-AND-SYMBOL-SPAN-001",
            Severity::High,
            "ais-cli backlog must integrate scan_all_workspace_opportunities (OPP-*) and attach Top complex functions spans",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
