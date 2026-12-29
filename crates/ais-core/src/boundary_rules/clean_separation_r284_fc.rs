use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round284_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_fc_prod = ctx.norm.contains("apps/product/") || ctx.norm.contains("r284_fc/");
    if in_fc_prod
        && prod.contains("metrics::record_http_request(")
        && (!prod.contains("MatchedPath") || !prod.contains("/unmatched"))
    {
        findings.push(make_finding(
            "METRICS-MATCHED-PATH-UNIVERSAL-R284-FC-001",
            Severity::Critical,
            "Every HTTP metrics middleware calling record_http_request must use Axum MatchedPath and static /unmatched bucket",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r284_fc/app_main.rs"))
        && prod.contains("fn apply_app_middleware_stack")
        && !prod.contains("track_http_metrics")
    {
        findings.push(make_finding(
            "METRICS-MATCHED-PATH-UNIVERSAL-R284-FC-001",
            Severity::High,
            "apps/product/app must wire bounded MatchedPath track_http_metrics middleware",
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
            check_round284_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r284_fc_rules() {
        assert!(run(
            "relocated/r284_fc/metrics.rs",
            "async fn m(req: Request) { metrics::record_http_request(\"GET\", req.uri().path(), 200, 0.1); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "METRICS-MATCHED-PATH-UNIVERSAL-R284-FC-001"));
        assert!(run(
            "relocated/r284_fc/app_main.rs",
            "fn apply_app_middleware_stack(r: Router) -> Router { r }\n"
        )
        .iter()
        .any(|f| f.rule_code == "METRICS-MATCHED-PATH-UNIVERSAL-R284-FC-001"));
    }
}
