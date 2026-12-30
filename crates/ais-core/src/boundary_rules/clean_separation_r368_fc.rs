use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round368_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "NO-FABRICATED-APPLICANT-SCORE-FALLBACK-R368-FC-001";
    if (ctx.norm.ends_with("provider/pages/applications.rs")
        || ctx.norm.contains("r368_fc/provider_apps.rs"))
        && (prod.contains(".unwrap_or(700)") || prod.contains(".unwrap_or(680)"))
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Provider application pages must never fabricate a hardcoded 700/680 credit score fallback; show real model score or 0/Unscored",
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
            check_round368_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r368_fc_rules() {
        assert!(run(
            "relocated/r368_fc/provider_apps.rs",
            "fn f(score: Option<i32>) -> i32 { score.unwrap_or(700) }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-FABRICATED-APPLICANT-SCORE-FALLBACK-R368-FC-001"));
    }
}
