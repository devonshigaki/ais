use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w123_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if is_srv {
        check_w123_srv(ctx, findings);
    }
    if is_agents {
        check_w123_agents(ctx, findings);
    }
    check_w123_cargo_gzip(ctx, findings);
}

fn check_w123_cargo_gzip(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_target_manifest = ctx.norm.ends_with("agents/Cargo.toml")
        || ctx.norm.ends_with("crates/shigaki-srv/Cargo.toml")
        || ctx.norm.ends_with("ais/Cargo.toml")
        || (ctx.norm == "Cargo.toml" && ctx.raw.contains("ais-core"));
    if !is_target_manifest {
        return;
    }
    for line in ctx.raw.lines() {
        let t = line.trim();
        if t.starts_with("reqwest")
            && t.contains("default-features = false")
            && !t.contains("\"gzip\"")
        {
            emit(
                ctx,
                findings,
                "PERF-REQWEST-WIRE-COMPRESSION-ENABLED-001",
                Severity::High,
                "reqwest with default-features = false must enable \"gzip\" wire compression",
            );
            break;
        }
    }
}

fn check_w123_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/ais-cli/src/daemon.rs") {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("Router::new()")
                && (!prod.contains("CompressionLayer")
                    || !prod.contains("SizeAbove")
                    || !prod.contains("video/"))
            {
                emit(
                    ctx,
                    findings,
                    "PERF-HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-001",
                    Severity::High,
                    "HTTP router must attach CompressionLayer with DefaultPredicate + SizeAbove + video/ exclusion",
                );
            }
        }
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        && prod.contains("async fn handle_sablier_wake(")
        && !prod.contains("reentrant")
    {
        emit(
            ctx,
            findings,
            "SRV-SABLIER-REENTRANT-WAKE-AND-POST-FLUSH-STAMP-001",
            Severity::High,
            "handle_sablier_wake must permit idempotent same-wake_id re-entry to prevent self-deadlock",
        );
    }
}

fn check_w123_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-service/src/lib.rs")
        && prod.contains("pub fn build_router(")
        && (!prod.contains("CompressionLayer")
            || !prod.contains("SizeAbove")
            || !prod.contains("video/"))
    {
        emit(
            ctx,
            findings,
            "PERF-HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-001",
            Severity::High,
            "agent-service build_router must attach CompressionLayer with DefaultPredicate + SizeAbove + video/ exclusion",
        );
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        && prod.contains("pub async fn fetch_twenty_cursor_page(")
        && !prod.contains("try_fetch_twenty_graphql_page")
    {
        emit(
            ctx,
            findings,
            "PERF-TWENTY-GRAPHQL-ADAPTIVE-PROJECTION-001",
            Severity::High,
            "fetch_twenty_cursor_page must use adaptive Extended->Core projected /graphql with /rest/ fallback",
        );
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/satellites.rs")
        && prod.contains("pub async fn hybrid_rag_search(")
        && !prod.contains("fetch_embedding_vectors_batch")
    {
        emit(
            ctx,
            findings,
            "PERF-EMBEDDINGS-SINGLE-BATCH-NO-NPLUS1-001",
            Severity::High,
            "hybrid_rag_search must batch [query, docs...] into one /v1/embeddings POST",
        );
    }
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        && extract_all_rust_fn_spans(prod, None, "run_cold_satellite_entity_tick")
            .into_iter()
            .any(|span| {
                matches!(
                    (
                        span.find("sablier:cold_bg_wake"),
                        span.find("run_entity_activity_sweep_for")
                    ),
                    (Some(s), Some(r)) if s < r
                )
            })
    {
        emit(
            ctx,
            findings,
            "SRV-SABLIER-REENTRANT-WAKE-AND-POST-FLUSH-STAMP-001",
            Severity::High,
            "run_cold_satellite_entity_tick must stamp sablier:cold_bg_wake after run_entity_activity_sweep_for",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
