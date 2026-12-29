use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w132_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
                && prod.contains("fn handle_http_conn")
            {
                let ok = extract_all_rust_fn_spans(prod, None, "handle_http_conn")
                    .iter()
                    .all(|s| s.contains("MAX_KEEPALIVE_REQS") && s.contains("set_nodelay"));
                if !ok {
                    emit(
                        ctx,
                        findings,
                        "SRV-GOVERNOR-SERVER-KEEPALIVE-W132-001",
                        Severity::High,
                        "gpu_governor.rs::handle_http_conn must serve bounded HTTP/1.1 keep-alive with TCP_NODELAY to prevent :8097 TIME-WAIT churn",
                    );
                }
            }
        }
        if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
            && ctx.raw.contains("applyEdgeSecurityBaseline")
            && !ctx.raw.contains("stripNoncesFromEarlyHintsLink")
        {
            emit(
                ctx,
                findings,
                "EDGE-EARLY-HINTS-NO-NONCE-LEAK-W132-002",
                Severity::High,
                "failover-worker.js must strip per-request CSP nonce= attributes from Link preload headers so 103 Early Hints never caches stale nonces",
            );
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if ctx.norm.ends_with("crates/agent-mcp/src/doc_hygiene.rs")
                && prod.contains("classify_and_chunk_documents")
                && !prod.contains("fn compact_ambient_noise")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-AMBIENT-NOISE-COMPACT-W132-003",
                    Severity::High,
                    "doc_hygiene.rs must provide compact_ambient_noise() to shed base64/minified walls before LLM KV allocation",
                );
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
