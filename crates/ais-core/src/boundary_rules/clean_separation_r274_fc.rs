use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round274_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("api/src/middleware/metrics.rs")
        || ctx.norm.contains("r274_fc/metrics.rs"))
        && prod.contains("fn track_http_metrics")
        && (!prod.contains("MatchedPath") || !prod.contains("/unmatched"))
    {
        findings.push(make_finding(
            "METRICS-MATCHED-PATH-CARDINALITY-AND-TIER1-ADMISSION-R274-FC-001",
            Severity::Critical,
            "HTTP metrics middleware must label requests via Axum MatchedPath and bucket unmatched 404s to /unmatched",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("shared-wiring/src/admission.rs")
        || ctx.norm.contains("r274_fc/admission.rs"))
        && prod.contains("fn is_tier1_request")
        && (!prod.contains("\"/ready\"")
            || !prod.contains("\"/livez\"")
            || !prod.contains("\"/v1/payments\""))
    {
        findings.push(make_finding(
            "METRICS-MATCHED-PATH-CARDINALITY-AND-TIER1-ADMISSION-R274-FC-001",
            Severity::High,
            "AdmissionController::is_tier1_request must protect /livez, /ready, and /v1/payments under PSI load",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("apps/product/mcp/src/main.rs")
        || ctx.norm.contains("r274_fc/mcp_main.rs"))
        && prod.contains("fn build_router")
        && (!prod.contains("CompressionLayer") || !prod.contains("CatchPanicLayer"))
    {
        findings.push(make_finding(
            "HTTP-MCP-COMPRESSION-AND-SHUTDOWN-JOIN-R274-FC-002",
            Severity::High,
            "MCP server router must attach SSE/video-safe CompressionLayer and CatchPanicLayer",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r274_fc/app_main.rs"))
        && prod.contains("run_eager_webhook_consumer")
        && !prod.contains("eager_webhook_worker.await")
    {
        findings.push(make_finding(
            "HTTP-MCP-COMPRESSION-AND-SHUTDOWN-JOIN-R274-FC-002",
            Severity::High,
            "app/src/main.rs must await eager_webhook_worker JoinHandle during graceful SIGTERM shutdown",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round274_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r274_fc_rules() {
        assert!(run(
            "relocated/r274_fc/metrics.rs",
            "pub async fn track_http_metrics(req: Request, next: Next) { let p = req.uri().path(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "METRICS-MATCHED-PATH-CARDINALITY-AND-TIER1-ADMISSION-R274-FC-001"));
        assert!(run(
            "relocated/r274_fc/mcp_main.rs",
            "fn build_router() -> Router { Router::new() }\n"
        )
        .iter()
        .any(|f| f.rule_code == "HTTP-MCP-COMPRESSION-AND-SHUTDOWN-JOIN-R274-FC-002"));
    }
}
