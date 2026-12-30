use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round370_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "NO-BUFFER-UNORDERED-PROFILE-FANOUT-R370-FC-001";
    if (ctx.norm.contains("apps/product/app/src/routes/") || ctx.norm.contains("r370_fc/routes.rs"))
        && prod.contains("buffer_unordered(")
        && (prod.contains("user_profile_repo.get_by_id")
            || prod.contains("user_profile_repo.get_by_azure_id")
            || prod.contains("repo.get_by_id(&id)"))
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "Routes must batch user profile lookups via get_by_ids / get_by_azure_ids instead of buffer_unordered fan-out",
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
            check_round370_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r370_fc_rules() {
        assert!(run(
            "relocated/r370_fc/routes.rs",
            "async fn f() { s.map(|id| state.user_profile_repo.get_by_id(&id)).buffer_unordered(20).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-BUFFER-UNORDERED-PROFILE-FANOUT-R370-FC-001"));
    }
}
