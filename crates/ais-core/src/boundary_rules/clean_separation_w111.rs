use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w111_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w111_srv(ctx, findings);
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for fn_name in [
                "fetch_usaspending_awards_with_base",
                "fetch_cfpb_complaints_with_base",
            ] {
                for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                    if !span.contains("gov_public_cache_get")
                        || !span.contains("send_gov_request_with_retry")
                    {
                        emit(
                            ctx,
                            findings,
                            "AGENT-MCP-GOV-PUBLIC-CACHE-AND-RETRY-001",
                            Severity::Medium,
                            "fetch_usaspending_awards/cfpb_complaints must use bounded 6h cache and transient retry",
                        );
                        return;
                    }
                }
            }
        }
    }
}

fn emit(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w111_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs") {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for span in extract_all_rust_fn_spans(prod, None, "run_disk_healer_tick") {
                if !span.contains("read_workload_psi_io")
                    || !span.contains("evaluate_disk_failure_reason_debounced")
                {
                    emit(
                        ctx,
                        findings,
                        "DISK-HEALER-WORKLOAD-PSI-AND-2TICK-HYSTERESIS-001",
                        Severity::High,
                        "run_disk_healer_tick must scope PSI I/O to workload slices with 2-tick debounce",
                    );
                    break;
                }
            }
            for span in extract_all_rust_fn_spans(
                prod,
                None,
                "prune_stale_docker_build_cache_and_images_if_idle",
            ) {
                if !span.contains("run_docker_prune_step") {
                    emit(
                        ctx,
                        findings,
                        "DISK-HEALER-HONEST-PRUNE-COUNT-AND-K3S-CTR-DEDUP-001",
                        Severity::Medium,
                        "prune_stale_docker_build_cache_and_images_if_idle must count only non-zero reclaimed prunes",
                    );
                    break;
                }
            }
            if prod.contains("fn collect_protected_container_images")
                && !prod.contains("is_k8s_image_needed_in_docker")
            {
                emit(
                    ctx,
                    findings,
                    "DISK-HEALER-HONEST-PRUNE-COUNT-AND-K3S-CTR-DEDUP-001",
                    Severity::Medium,
                    "collect_protected_container_images must deduplicate K3s native-containerd images from dockerd",
                );
            }
        }
    }
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("class SovereignEpochCoordinator")
        && ctx.raw.contains("function isSablierScannerProbe(")
        && (!ctx.raw.contains("isBlockedSablierBotUa")
            || !ctx.raw.contains("/.well-known/acme-challenge/"))
    {
        emit(
            ctx,
            findings,
            "EDGE-SABLIER-BOT-UA-AND-ACME-SAFE-DROP-001",
            Severity::High,
            "isSablierScannerProbe must block crawler UAs on Sablier hosts while exempting ACME challenges",
        );
    }
}
