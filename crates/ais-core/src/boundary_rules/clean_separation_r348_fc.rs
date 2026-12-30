use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round348_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "PLAID-PENDING-POSTED-DEDUP-AND-RETROACTIVE-CONSENT-R348-FC-001";
    if (ctx.norm.ends_with("reports/generate/pipeline.rs")
        || ctx.norm.contains("r348_fc/pipeline.rs"))
        && prod.contains("fn build_report_financial_summary")
        && !prod.contains("dedupe_superseded_pending_transactions")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "build_report_financial_summary must deduplicate superseded Plaid pending_transaction_id pairs before cashflow aggregation",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/matching/preference.rs")
        || ctx.norm.contains("r348_fc/preference.rs"))
        && prod.contains("async fn batch_score_products")
        && prod.contains("try_join_all")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "PreferenceMatchingService::batch_score_products must load preferences once instead of N concurrent get_by_id calls",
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
            check_round348_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r348_fc_rules() {
        assert!(run(
            "relocated/r348_fc/pipeline.rs",
            "fn build_report_financial_summary() { let _ = 1; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PLAID-PENDING-POSTED-DEDUP-AND-RETROACTIVE-CONSENT-R348-FC-001"));
    }
}
