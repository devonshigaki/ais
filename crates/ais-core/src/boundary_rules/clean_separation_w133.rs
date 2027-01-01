use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w133_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w133_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w133_agents(ctx, findings);
    }
}

fn check_w133_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
            if prod.contains("pub const MODELS_RTX3060_INI")
                && !prod.contains("include_str!(\"../../../../infra/tuning/models.ini\")")
            {
                emit(
                    ctx,
                    findings,
                    "SRV-MODELS-INI-NO-SPLIT-BRAIN-W133-001",
                    Severity::High,
                    "host_ops.rs must embed infra/tuning/models.ini via include_str! instead of duplicating a stale inline INI copy",
                );
            }
            let exceeds_vbios_pl = prod.contains("[\"-pl\", \"213")
                || prod.contains("[\"-pl\", \"22")
                || prod.contains("[\"-pl\", \"23")
                || prod.contains("[\"-pl\", \"24")
                || prod.contains("[\"-pl\", \"25")
                || prod.contains("[\"-pl\", \"3");
            if exceeds_vbios_pl || prod.contains("\"-lgc\"") || prod.contains("\"-lmc\"") {
                emit(
                    ctx,
                    findings,
                    "SRV-GPU-LONGEVITY-AND-SANDBOX-W133-002",
                    Severity::Critical,
                    "host_ops.rs must never exceed RTX 3060 VBIOS max power limit (212W) or lock core/mem clocks",
                );
            }
        }
    }
    if ctx.norm.ends_with("infra/tuning/models.ini") && ctx.raw.contains("[gemma4-12b-it-mtp]") {
        let sec = ctx
            .raw
            .split_once("[gemma4-12b-it-mtp]")
            .map(|(_, r)| r.split("\n[").next().unwrap_or(r))
            .unwrap_or("");
        if !sec.contains("backend-sampling = false") || !sec.contains("sleep-idle-seconds = -1") {
            emit(
                ctx,
                findings,
                "SRV-MODELS-INI-NO-SPLIT-BRAIN-W133-001",
                Severity::High,
                "models.ini [gemma4-12b-it-mtp] must pin backend-sampling = false and sleep-idle-seconds = -1",
            );
        }
    }
    if ctx.norm.contains("infra/systemd/sovereign-")
        && ctx.norm.ends_with(".service")
        && !ctx.norm.contains("cni-proxy")
        && ctx.raw.contains("/srv/ai/bin/")
        && (!ctx.raw.contains("NoNewPrivileges=yes")
            || !ctx.raw.contains("ProtectSystem=strict")
            || !ctx.raw.contains("IPAddressDeny=any")
            || !ctx.raw.contains("MemorySwapMax=0"))
    {
        emit(
            ctx,
            findings,
            "SRV-GPU-LONGEVITY-AND-SANDBOX-W133-002",
            Severity::Critical,
            "Inference systemd units must enforce NoNewPrivileges=yes, ProtectSystem=strict, IPAddressDeny=any, and MemorySwapMax=0",
        );
    }
}

fn check_w133_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-mcp/src/doc_hygiene.rs")
        && prod.contains("fn chunk_canonical_doc")
        && !extract_all_rust_fn_spans(prod, None, "chunk_canonical_doc")
            .iter()
            .any(|s| s.contains("compact_ambient_noise("))
    {
        emit(
            ctx,
            findings,
            "AGENT-NOISE-COMPACT-WIRED-AND-FULL-CORPUS-CONFLICTS-W133-003",
            Severity::High,
            "doc_hygiene.rs::chunk_canonical_doc must actively invoke compact_ambient_noise()",
        );
    }
    if ctx
        .norm
        .ends_with("crates/agent-service/src/team_portal.rs")
        && prod.contains("fn portal_docs_conflicts_api")
        && extract_all_rust_fn_spans(prod, None, "portal_docs_conflicts_api")
            .iter()
            .any(|s| s.contains("list_all_exemplars(2048)"))
    {
        emit(
            ctx,
            findings,
            "AGENT-NOISE-COMPACT-WIRED-AND-FULL-CORPUS-CONFLICTS-W133-003",
            Severity::High,
            "team_portal.rs::portal_docs_conflicts_api must scan >= 8192 chunks instead of truncating at 2048",
        );
    }
    if (ctx.norm.contains("crates/agent-harness/") || ctx.norm.contains("crates/agent-loop/"))
        && prod.contains("unimerge-08b")
    {
        emit(
            ctx,
            findings,
            "AGENT-COMMUNITY-MERGE-UNTRUSTED-DATA-ONLY-W133-004",
            Severity::Critical,
            "Community multi-donor merge unimerge-08b is quarantined to read-only OCR quorum and forbidden in autocode/tool-calling crates",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
