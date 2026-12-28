use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w122_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if is_srv {
        check_w122_srv(ctx, findings);
    }
    if is_agents {
        check_w122_agents(ctx, findings);
    }
}

fn check_w122_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("recordWebhookReplayOutcome(")
        && !ctx.raw.contains("TERMINAL_WEBHOOK_CLIENT_STATUSES")
    {
        emit(
            ctx,
            findings,
            "EDGE-WEBHOOK-REPLAY-OUTCOME-CCN-BOUND-001",
            Severity::High,
            "failover-worker.js must use table-driven TERMINAL_WEBHOOK_CLIENT_STATUSES to bound CCN <= 6",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/parity.rs")
        && prod.contains("fn check_deployed_manifest_sha(")
        && !prod.contains("check_multi_component_deploy_manifests")
    {
        emit(
            ctx,
            findings,
            "SRV-MULTI-COMPONENT-DEPLOY-MANIFEST-ATTEST-001",
            Severity::High,
            "verify/parity.rs must attest agent, agent-loop & ais deploy manifests alongside shigaki-srv",
        );
    }
}

fn check_w122_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        && prod.contains("fn should_wake_crm_for_entity(")
        && (!prod.contains("has_coalesced_reports")
            || !prod.contains("COALESCED_REPORT_MAX_AGE_SECS")
            || extract_all_rust_fn_spans(prod, None, "ais_ops_enclave_should_wake")
                .into_iter()
                .any(|s| !s.contains("has_coalesced_reports")))
    {
        emit(
            ctx,
            findings,
            "AGT-COLD-ENCLAVE-EOD-AND-COALESCED-SABLIER-001",
            Severity::High,
            "scheduler.rs must wire has_coalesced_reports into both should_wake_crm_for_entity and ais_ops_enclave_should_wake",
        );
    }
    if ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        && prod.contains("pub fn record_tool_health(")
        && (!prod.contains("last_status NOT IN ('OK', 'MISSING_KEY_SKIPPED')")
            || !prod.contains("consecutive_failures=0"))
    {
        emit(
            ctx,
            findings,
            "AGT-TOOL-HEALTH-MISSING-KEY-NOOP-GUARD-001",
            Severity::Medium,
            "cell_store.rs must keep MISSING_KEY_SKIPPED at consecutive_failures=0 with 3600s no-op write guard",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
