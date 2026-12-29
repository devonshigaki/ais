use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round263_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("apps/product/api/src/main.rs")
        || ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r263_fc/http_main.rs"))
        && prod.contains("fn apply_ap")
        && (!prod.contains("CompressionLayer")
            || !prod.contains("SizeAbove::new(256)")
            || !prod.contains("video/"))
    {
        findings.push(make_finding(
            "HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-FC-R263-FC-001",
            Severity::High,
            "HTTP router must attach CompressionLayer with DefaultPredicate, SizeAbove::new(256), and video/ exclusion",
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
            check_round263_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r263_fc_rules() {
        assert!(run(
            "relocated/r263_fc/http_main.rs",
            "fn apply_api_middleware_stack(r: Router) -> Router { r }\n"
        )
        .iter()
        .any(|f| f.rule_code == "HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-FC-R263-FC-001"));
        assert!(run(
            "relocated/r263_fc/http_main.rs",
            "fn apply_api_middleware_stack(r: Router) -> Router { let _ = (CompressionLayer::new(), SizeAbove::new(256), \"video/\"); r }\n"
        )
        .is_empty());
    }
}
