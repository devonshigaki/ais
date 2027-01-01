use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w57_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && ((ctx.norm.contains("infra/systemd/") || ctx.norm.contains("/w57/"))
            && (ctx.norm.ends_with(".service")
                || ctx.norm.ends_with("llama_vulkan.env")
                || ctx.norm.ends_with("models.ini")))
    {
        check_w57_systemd_ssot(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w57_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        check_w57_agents_rust(ctx, prod, findings);
    }
}

fn emit_w57(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn parse_mem_mib(raw: &str, key: &str) -> Option<u64> {
    raw.lines().find_map(|l| {
        let val = l.trim().strip_prefix(key)?.trim();
        if let Some(g) = val.strip_suffix('G') {
            g.parse::<u64>().ok().map(|n| n * 1024)
        } else if let Some(m) = val.strip_suffix('M') {
            m.parse::<u64>().ok()
        } else {
            None
        }
    })
}

fn check_w57_systemd_ssot(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains("GTX 670")
        || ctx.raw.contains("Kepler")
        || ctx.raw.contains("llama-burst-vulkan")
        || ctx.raw.contains("VK_DRIVER_FILES")
        || ctx.raw.contains("Vulkan0,Vulkan1")
    {
        emit_w57(
            ctx,
            findings,
            "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001",
            Severity::High,
            "Retired GTX 670 / Dual-Kepler / Vulkan configs must be removed from infra/systemd and infra/tuning",
        );
        return;
    }
    if ctx.norm.ends_with("sovereign-autocode.service") {
        let hi = parse_mem_mib(ctx.raw, "MemoryHigh=");
        let mx = parse_mem_mib(ctx.raw, "MemoryMax=");
        let has_fast_target = ctx
            .raw
            .contains("CARGO_TARGET_DIR=/srv/nvme_vault/cargo_target/autocode")
            || ctx
                .raw
                .contains("CARGO_TARGET_DIR=/mnt/pro_ssd/cargo_target/autocode");
        if !has_fast_target || hi.zip(mx).is_some_and(|(h, m)| h != m) {
            emit_w57(
                ctx,
                findings,
                "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001",
                Severity::High,
                "sovereign-autocode.service must build onto /srv/nvme_vault/cargo_target/autocode (or /mnt/pro_ssd fallback) with MemoryHigh == MemoryMax",
            );
        }
    }
}

fn check_w57_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w57/hardware.rs")
    {
        if prod.contains("Dual GTX 670") || !prod.contains("sovereign-autocode.timer") {
            emit_w57(
                ctx,
                findings,
                "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001",
                Severity::High,
                "verify/hardware.rs must verify sovereign-autocode.timer without stale Dual GTX 670 banners",
            );
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w57/beta_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_units") {
            if !s.contains("cuda.conf") {
                emit_w57(
                    ctx,
                    findings,
                    "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001",
                    Severity::High,
                    "beta_deploy.rs::sync_live_systemd_units must prune obsolete cuda.conf drop-ins",
                );
                break;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || ctx.norm.ends_with("/w57/agent_deploy.rs")
    {
        let builds_loop = prod.contains("agent-loop");
        let cleans_dist = extract_all_rust_fn_spans(prod, None, "run_agent_deploy")
            .into_iter()
            .any(|s| s.contains("remove_dir_all") && s.contains("dist"));
        if !builds_loop || !cleans_dist {
            emit_w57(
                ctx,
                findings,
                "SRV-AGENT-DEPLOY-LOOP-BIN-AND-CLEAN-DIST-001",
                Severity::High,
                "ops/agent_deploy.rs must build/install agent-loop and remove dist staging dir after rollout",
            );
        }
    }
}

fn check_w57_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w57/autocode.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if !s.contains("update_last_error") || !s.contains("SKIP_DIRTY_BASE_REPO") {
                emit_w57(
                    ctx,
                    findings,
                    "AGT-AUTOCODE-QUARANTINE-DIAG-AND-DIRTY-PREFLIGHT-001",
                    Severity::High,
                    "autocode.rs::run_autocode_cycle must update_last_error on quarantine and preflight-skip dirty portfolio repos",
                );
                break;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/agent-core/src/freshprotocol_bridge.rs")
        || ctx.norm.ends_with("/w57/freshprotocol_bridge.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "reconcile_pending_anchors_with_substrate") {
            if !s.contains("sqld_hrana_pipeline_batch") {
                emit_w57(
                    ctx,
                    findings,
                    "AGT-HRANA-PIPELINE-BATCH-ANCHORS-001",
                    Severity::Medium,
                    "reconcile_pending_anchors_with_substrate must batch anchor updates via sqld_hrana_pipeline_batch",
                );
                break;
            }
        }
    }
}
