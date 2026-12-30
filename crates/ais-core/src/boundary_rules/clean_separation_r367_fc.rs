use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round367_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "NO-UNSCOPED-CRUD-LIST-IN-TENANT-ROUTES-R367-FC-001";
    if (ctx.norm.contains("apps/product/app/src/routes/")
        || ctx.norm.contains("apps/product/api/src/routes/")
        || ctx.norm.contains("r367_fc/provider_route.rs"))
        && prod.contains(".offer_analytics_repo.list(None)")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Provider routes must call offer_analytics_repo.list_by_provider instead of disabled unscoped .list(None)",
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
            check_round367_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r367_fc_rules() {
        assert!(run(
            "relocated/r367_fc/provider_route.rs",
            "async fn load() { let _ = state.offer_analytics_repo.list(None).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-UNSCOPED-CRUD-LIST-IN-TENANT-ROUTES-R367-FC-001"));
    }
}
