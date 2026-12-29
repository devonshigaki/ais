use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w127_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w127_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w127_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w127_agents_rust(ctx, prod, findings);
        }
    }
}

fn check_w127_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        && prod.contains("fn fetch_x_recent_search")
    {
        let has_norm = prod.contains("fn normalize_x_bearer_token");
        let calls_norm = extract_all_rust_fn_spans(prod, None, "fetch_x_recent_search")
            .into_iter()
            .all(|s| s.contains("normalize_x_bearer_token"));
        let digest_norm = extract_all_rust_fn_spans(prod, None, "x_bearer_digest")
            .into_iter()
            .all(|s| s.contains("normalize_x_bearer_token"));
        if !has_norm || !calls_norm || !digest_norm {
            emit(
                ctx,
                findings,
                "AGENT-X-BEARER-PERCENT-CANONICALIZE-W127-001",
                Severity::High,
                "crm_analytics.rs must canonicalize X bearer tokens via normalize_x_bearer_token (%2B/%3D)",
            );
        }
    }
}

fn yaml_block<'a>(raw: &'a str, marker: &str) -> Option<&'a str> {
    let start = raw.find(marker)?;
    let rest = &raw[start + marker.len()..];
    let mut end = rest.len();
    let mut offset = 0;
    for line in rest.lines() {
        let len = line.len() + 1;
        if offset > 0 && !line.trim().is_empty() && !line.starts_with("      ") {
            end = offset;
            break;
        }
        offset += len;
    }
    Some(&rest[..end.min(rest.len())])
}

fn check_w127_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/dynamic-k8s.yml") && ctx.raw.contains("edge-meet-limits:") {
        let meet_ok =
            yaml_block(ctx.raw, "edge-meet-limits:").is_some_and(|b| b.contains("edge-compress"));
        let beta_stream_ok = yaml_block(ctx.raw, "beta-streaming-limits:")
            .is_some_and(|b| b.contains("edge-compress"));
        let api_ok = yaml_block(ctx.raw, "edge-api-limits:")
            .is_some_and(|b| b.contains("edge-compress"))
            && yaml_block(ctx.raw, "beta-api-limits:").is_some_and(|b| b.contains("edge-compress"))
            && ctx.raw.contains("standalone-api-https:");
        let core_safe =
            yaml_block(ctx.raw, "edge-core-limits:").is_none_or(|b| !b.contains("edge-compress"));
        if !meet_ok || !beta_stream_ok || !api_ok || !core_safe {
            emit(
                ctx,
                findings,
                "TRAEFIK-MEET-AND-API-BREACH-SAFE-COMPRESS-W127-002",
                Severity::High,
                "dynamic-k8s.yml must compress meet/beta-streaming/api via edge-compress (+ standalone-api-https) while keeping edge-core-limits BREACH-safe",
            );
        }
    }
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("drainBufferedWebhooksBatch")
    {
        let ok = ctx.raw.contains("const REPLAY_DRAIN_BATCH_LIMIT =")
            && ctx.raw.contains("const FAST_REPLAY_CONTINUATION_MS =")
            && ctx.raw.contains("LIMIT ${REPLAY_DRAIN_BATCH_LIMIT}");
        if !ok {
            emit(
                ctx,
                findings,
                "CF-PAID-FAST-WEBHOOK-DRAIN-AND-OBSERVABILITY-W127-004",
                Severity::High,
                "failover-worker.js must use Paid-tier REPLAY_DRAIN_BATCH_LIMIT and FAST_REPLAY_CONTINUATION_MS",
            );
        }
    }
    if ctx.norm.ends_with("infra/cloudflare/wrangler.toml")
        && ctx.raw.contains("[triggers]")
        && (!ctx.raw.contains("[observability]") || !ctx.raw.contains("enabled = true"))
    {
        emit(
            ctx,
            findings,
            "CF-PAID-FAST-WEBHOOK-DRAIN-AND-OBSERVABILITY-W127-004",
            Severity::Medium,
            "wrangler.toml must enable [observability] enabled = true on Workers Paid",
        );
    }
}

fn check_w127_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        && prod.contains("fn reclaim_kubepods_file_cache_in")
    {
        let ok = extract_all_rust_fn_spans(prod, None, "reclaim_kubepods_file_cache_in")
            .iter()
            .all(|s| s.contains("max_b * 25") && s.contains("2 * 1024 * 1024 * 1024"));
        if !ok {
            emit(
                ctx,
                findings,
                "SRV-KUBEPODS-SOFT-RECLAIM-AND-SWAPLESS-W127-003",
                Severity::High,
                "cgroups.rs::reclaim_kubepods_file_cache_in must reclaim inactive_file above 25% of memory.max (2 GiB DB floor)",
            );
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
