use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round366_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "PROVIDER-SCOPED-CONSENT-AND-PRIVATE-SHARE-ISOLATION-R366-FC-001";
    if (ctx.norm.ends_with("report_repo/repo.rs") || ctx.norm.contains("r366_fc/report_repo.rs"))
        && prod.contains("SCORING_SUMMARIES_SQL")
        && prod.contains("FROM report_shares rs")
    {
        findings.push(make_finding(
            rule,
            Severity::Critical,
            "SCORING_SUMMARIES_SQL must never fold unattributed 1-to-1 report_shares rows into global workflow discovery consent",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r366_fc/workflow_types.rs"))
        && prod.contains("fn filter_consented_summaries")
        && !prod.contains("is_consented_for_provider")
    {
        findings.push(make_finding(
            rule,
            Severity::Critical,
            "filter_consented_summaries must enforce provider-scoped consent via is_consented_for_provider",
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
            check_round366_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r366_fc_rules() {
        assert!(run(
            "relocated/r366_fc/report_repo.rs",
            "const SCORING_SUMMARIES_SQL: &str = \"SELECT 1 FROM report_shares rs\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "PROVIDER-SCOPED-CONSENT-AND-PRIVATE-SHARE-ISOLATION-R366-FC-001"));
    }
}
