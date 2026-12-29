use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w125_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    check_w125_traefik_compress(ctx, findings);
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w125_universal_router_compression(ctx, prod, findings);
    check_w125_breach_cookie_html_guard(ctx, prod, findings);
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w125_agents_storage(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w125_srv_pg_retention(ctx, prod, findings);
    }
}

fn check_w125_traefik_compress(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/dynamic-k8s.yml")
        && ctx.raw.contains("edge-limits:")
        && (!ctx.raw.contains("edge-compress:")
            || !ctx.raw.contains("minResponseBodyBytes:")
            || !ctx.raw.contains("text/event-stream"))
    {
        emit(
            ctx,
            findings,
            "SRV-TRAEFIK-DYNAMIC-COMPRESS-SAFE-001",
            Severity::High,
            "dynamic-k8s.yml must define edge-compress with minResponseBodyBytes and text/event-stream exclusion",
        );
    }
}

fn check_w125_universal_router_compression(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_app_router = ctx.norm.ends_with("crates/blockchain-node/src/rpc/mod.rs")
        || ctx.norm.ends_with("crates/nomt-sidecar/src/main.rs")
        || ctx.norm.ends_with("crates/sim-service/src/router.rs")
        || ctx.norm.ends_with("apps/simulator/src/main.rs")
        || ctx.norm.ends_with("apps/product/api/src/main.rs");
    if !is_app_router {
        return;
    }
    if !prod.contains("CompressionLayer") || !prod.contains("SizeAbove") || !prod.contains("video/")
    {
        emit(
            ctx,
            findings,
            "PERF-AXUM-ROUTER-COMPRESSION-UNIVERSAL-001",
            Severity::High,
            "Application Axum router must attach CompressionLayer with DefaultPredicate + SizeAbove + video/ exclusion",
        );
    }
}

fn check_w125_breach_cookie_html_guard(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("apps/product/app/src/main.rs")
        && prod.contains("fn apply_app_middleware_stack(")
        && prod.contains("CompressionLayer")
        && (!prod.contains("SET_COOKIE")
            || !prod.contains("no-store")
            || !prod.contains("SizeAbove"))
    {
        emit(
            ctx,
            findings,
            "SEC-HTTP-BREACH-COOKIE-HTML-GUARD-001",
            Severity::High,
            "Cookie-authenticated SSR CompressionLayer must skip text/html responses carrying Set-Cookie or Cache-Control: no-store (BREACH CVE-2013-3587)",
        );
    }
}

fn check_w125_agents_storage(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_apollo_writer = ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("crates/agent-roles/src/crm_hygiene.rs");
    if is_apollo_writer
        && prod.contains("upsert_apollo_cache(")
        && (prod.contains("raw_json: aval.to_string()")
            || prod.contains("raw_json: fetched.to_string()")
            || prod.contains("raw_json: val.to_string().chars().take(")
            || !prod.contains("project_apollo_payload_for_cache"))
    {
        emit(
            ctx,
            findings,
            "AGT-APOLLO-CACHE-PROJECTED-JSON-001",
            Severity::High,
            "crm_apollo_cache writes must project via project_apollo_payload_for_cache (no raw 200KB dumps or broken char truncation)",
        );
    }
    if ctx.norm.ends_with("crates/agent-harness/src/lib.rs")
        && prod.contains("pub struct StepJournal")
        && (prod.contains("PRAGMA synchronous=FULL") || !prod.contains("incremental_vacuum"))
    {
        emit(
            ctx,
            findings,
            "AGT-STEP-JOURNAL-WAL-NORMAL-001",
            Severity::High,
            "StepJournal must use PRAGMA synchronous=NORMAL and auto_vacuum=INCREMENTAL reclamation",
        );
    }
}

fn check_w125_srv_pg_retention(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/pg_integrity.rs")
        && prod.contains("fn maintain_twenty_timeline_activity(")
        && (!prod.contains("agentChatThread") || !prod.contains("agentReport.updated"))
    {
        emit(
            ctx,
            findings,
            "SRV-PG-CHAT-CASCADE-AND-TELEMETRY-TTL-001",
            Severity::High,
            "pg_integrity.rs must cascade-prune stale agentChatThread rows and expire machine-telemetry timelineActivity diffs after 7d",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
